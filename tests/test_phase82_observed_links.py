"""Phase 82: durable observed-link persistence tests.

These tests are fully offline and deterministic.  The only place that touches
the evidence pipeline (the mandatory critical regression test) intercepts all
HTTP via ``unittest.mock``; no DNS, target, credential, or live discovery is
performed anywhere in this module.

Coverage map (focused invariants):

* Immutability / determinism / identity ................. 1-5
* Binding-digest tamper detection ...................... 6-8
* URL rules (no mutation; reject unsafe) ............... 9-20
* Provenance / version / field validation .............. 21-26
* Authorization-confusion resistance .................. 27-29
* Raw-body / secret leakage resistance ................ 30-31
* ObservedLinkSet invariants .......................... 32-40
* build_observed_link_set factory ..................... 41-48
* ObservedLinkStore persist/reload/validate ........... 49-53
* MANDATORY end-to-end critical regression ............ 54
"""
from __future__ import annotations

import hashlib
import json
import time
from unittest import mock

import pytest

from agent.observed_links import (
    MAX_OBSERVED_LINKS, OBSERVED_LINK_SCHEMA_VERSION,
    OBSERVED_LINK_SET_SCHEMA_VERSION, PROVENANCE_VERSION, VALID_LINK_KINDS,
    ObservedLinkObservation, ObservedLinkSet, ObservedLinkStore,
    build_observed_link_set, _is_hex64)

# Pipeline scaffolding (mirrors tests/test_phase31_bounded_discovery_input.py).
from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import (
    ControlledEvidenceExecutor, StructuredBodyObservations)
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest)
from agent.dynamic_discovery import DiscoveredLink
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import validate_live_authorization
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state)
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import (
    SCOPE_SEMANTICS_WILDCARD_V2, Scope, ScopeAsset)
from scope_validator import ScopeValidator


# --------------------------------------------------------------------------- #
# Unit fixtures
# --------------------------------------------------------------------------- #

H = hashlib.sha256(b"seed-a").hexdigest()
H2 = hashlib.sha256(b"seed-b").hexdigest()
H3 = hashlib.sha256(b"seed-c").hexdigest()


def _obs(**changes) -> ObservedLinkObservation:
    values = dict(
        observed_url="https://carrier.test/apps/contacts", link_kind="html_href",
        program_id="13291", scope_fingerprint=H, source_result_id="res-1",
        source_result_digest=H, source_url_digest=H, controlled_request_id="req-1",
        bounded_plan_id="plan-1", mission_id="msn-1", authorization_id="auth-1",
        observation_index=0)
    values.update(changes)
    return ObservedLinkObservation(**values)


def _obs_seq(count: int, **shared):
    return tuple(
        _obs(observed_url=f"https://carrier.test/apps/app{i}",
             observation_index=i, **shared)
        for i in range(count))


def _set(observations=None, **changes) -> ObservedLinkSet:
    if observations is None:
        observations = (_obs(),)
    values = dict(
        program_id="13291", scope_fingerprint=H, source_result_id="res-1",
        source_result_digest=H, source_url_digest=H, controlled_request_id="req-1",
        bounded_plan_id="plan-1", mission_id="msn-1", authorization_id="auth-1",
        observations=observations)
    values.update(changes)
    return ObservedLinkSet(**values)


def _structured(link_urls=(), xhr_urls=(), **kw) -> StructuredBodyObservations:
    return StructuredBodyObservations(
        source_result_id=kw.get("source_result_id", "res-1"),
        controlled_request_id=kw.get("controlled_request_id", "req-1"),
        bounded_plan_id=kw.get("bounded_plan_id", "plan-1"),
        program_id=kw.get("program_id", "13291"),
        mission_id=kw.get("mission_id", "msn-1"),
        authorization_id=kw.get("authorization_id", "auth-1"),
        source_url_digest=kw.get("source_url_digest", H),
        links=tuple(DiscoveredLink(u) for u in link_urls),
        xhr_references=tuple(DiscoveredLink(u) for u in xhr_urls))


# --------------------------------------------------------------------------- #
# 1-5  Immutability / determinism / identity
# --------------------------------------------------------------------------- #

def test_01_observation_is_frozen_immutable():
    obs = _obs()
    with pytest.raises(Exception):
        obs.observed_url = "https://carrier.test/other"  # type: ignore[misc]


def test_02_deterministic_identity_and_binding():
    a, b = _obs(), _obs()
    assert a.observation_id == b.observation_id
    assert a.binding_digest == b.binding_digest
    assert _is_hex64(a.binding_digest)
    assert a.observation_id.startswith("olink-")


def test_03_distinct_index_distinct_identity():
    a = _obs(observation_index=0)
    b = _obs(observation_index=1)
    assert a.observation_id != b.observation_id
    assert a.binding_digest != b.binding_digest


def test_04_construction_autofills_binding_digest():
    obs = _obs()
    assert obs.binding_digest and _is_hex64(obs.binding_digest)


def test_05_reload_roundtrip_equal():
    obs = _obs()
    reloaded = ObservedLinkObservation.from_dict(obs.to_dict())
    assert reloaded == obs
    assert reloaded.binding_digest == obs.binding_digest
    assert reloaded.observation_id == obs.observation_id


# --------------------------------------------------------------------------- #
# 6-8  Binding-digest tamper detection
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("field,value", [
    ("observed_url", "https://carrier.test/apps/other"),
    ("link_kind", "xhr_reference"),
    ("program_id", "99999"),
    ("scope_fingerprint", H2),
    ("source_result_id", "res-2"),
    ("source_result_digest", H2),
    ("source_url_digest", H2),
    ("controlled_request_id", "req-2"),
    ("bounded_plan_id", "plan-2"),
    ("mission_id", "msn-2"),
    ("authorization_id", "auth-2"),
    ("observation_index", 7),
])
def test_06_binding_digest_detects_field_tamper(field, value):
    data = _obs().to_dict()
    data[field] = value
    data.pop("observation_id", None)  # isolate the binding-digest check
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


def test_07_tampered_binding_digest_value_rejected():
    data = _obs().to_dict()
    data["binding_digest"] = H2
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


def test_08_tampered_observation_id_rejected():
    data = _obs().to_dict()
    data["observation_id"] = "olink-" + "0" * 24
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


# --------------------------------------------------------------------------- #
# 9-20  URL rules
# --------------------------------------------------------------------------- #

def test_09_http_scheme_preserved():
    obs = _obs(observed_url="http://carrier.test/apps/example")
    assert obs.observed_url == "http://carrier.test/apps/example"


def test_10_https_scheme_preserved():
    obs = _obs(observed_url="https://carrier.test/apps/example")
    assert obs.observed_url == "https://carrier.test/apps/example"


def test_11_no_silent_http_to_https_upgrade():
    http_obs = _obs(observed_url="http://carrier.test/apps/example")
    https_obs = _obs(observed_url="https://carrier.test/apps/example")
    # Phase 82 never coerces one into the other; they are distinct records.
    assert http_obs.observed_url.startswith("http://")
    assert not http_obs.observed_url.startswith("https://")
    assert http_obs.binding_digest != https_obs.binding_digest
    assert http_obs.observation_id != https_obs.observation_id


def test_12_userinfo_authority_rejected():
    with pytest.raises(ValueError):
        _obs(observed_url="https://user:pass@carrier.test/apps/x")


def test_13_backslash_rejected():
    with pytest.raises(ValueError):
        _obs(observed_url="https://carrier.test/apps\\x")


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "data:text/html,x", "ftp://carrier.test/x",
    "file:///etc/passwd", "mailto:a@b.test",
])
def test_14_non_http_scheme_rejected(url):
    with pytest.raises(ValueError):
        _obs(observed_url=url)


def test_15_fragment_bearing_url_rejected():
    with pytest.raises(ValueError):
        _obs(observed_url="https://carrier.test/apps/x#frag")


def test_16_query_value_bearing_url_rejected():
    # A query VALUE would be stripped by the sanitizer -> not verbatim -> reject.
    with pytest.raises(ValueError):
        _obs(observed_url="https://carrier.test/apps/x?a=b")


def test_17_secretish_query_name_url_rejected():
    with pytest.raises(ValueError):
        _obs(observed_url="https://carrier.test/apps/x?token=abc")


def test_18_oversize_url_rejected():
    with pytest.raises(ValueError):
        _obs(observed_url="https://carrier.test/" + "a" * 2100)


def test_19_empty_url_rejected():
    with pytest.raises(ValueError):
        _obs(observed_url="")


def test_20_names_only_query_preserved():
    url = "https://carrier.test/apps/x?page&view"
    obs = _obs(observed_url=url)
    assert obs.observed_url == url  # names kept, verbatim


# --------------------------------------------------------------------------- #
# 21-26  Provenance / version / field validation
# --------------------------------------------------------------------------- #

def test_21_schema_and_provenance_versions_pinned():
    obs = _obs()
    assert obs.schema_version == OBSERVED_LINK_SCHEMA_VERSION
    assert obs.provenance_version == PROVENANCE_VERSION


def test_22_wrong_schema_version_rejected_on_reload():
    data = _obs().to_dict()
    data["schema_version"] = "bogus"
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


def test_23_wrong_provenance_version_rejected_on_reload():
    data = _obs().to_dict()
    data["provenance_version"] = 999
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


def test_24_invalid_link_kind_rejected():
    with pytest.raises(ValueError):
        _obs(link_kind="authorized_navigation")


@pytest.mark.parametrize("field", [
    "scope_fingerprint", "source_result_digest", "source_url_digest"])
@pytest.mark.parametrize("bad", ["nothex", "", "abc", H.upper(), H + "0"])
def test_25_non_hex_digests_rejected(field, bad):
    with pytest.raises(ValueError):
        _obs(**{field: bad})


@pytest.mark.parametrize("bad_index", [-1, True, "0", 1.0])
def test_26_invalid_observation_index_rejected(bad_index):
    with pytest.raises(ValueError):
        _obs(observation_index=bad_index)


# --------------------------------------------------------------------------- #
# 27-29  Authorization-confusion resistance
# --------------------------------------------------------------------------- #

def test_27_authorization_not_implied():
    obs = _obs()
    assert obs.authorization_implied is False
    assert obs.to_dict()["authorization_implied"] is False


def test_28_reload_rejects_authorization_implied_true():
    data = _obs().to_dict()
    data["authorization_implied"] = True
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


def test_29_no_authorization_or_decision_fields_present():
    keys = set(_obs().to_dict())
    forbidden = {"authorized", "decision", "authorization_decision",
                 "scope_authorized", "approved", "allow", "permit"}
    assert keys.isdisjoint(forbidden)


# --------------------------------------------------------------------------- #
# 30-31  Raw-body / secret leakage resistance
# --------------------------------------------------------------------------- #

def test_30_no_raw_or_secret_fields_in_serialization():
    from agent.observed_links import _FORBIDDEN_KEYS
    data = _obs().to_dict()
    # The record exposes exactly the known safe fields -- there is structurally
    # no slot for raw body/HTML, cookies, Authorization/Bearer, or secrets.
    expected_keys = {
        "schema_version", "provenance_version", "observed_url", "link_kind",
        "program_id", "scope_fingerprint", "source_result_id",
        "source_result_digest", "source_url_digest", "controlled_request_id",
        "bounded_plan_id", "mission_id", "authorization_id", "observation_index",
        "binding_digest", "observation_id", "authorization_implied"}
    assert set(data) == expected_keys
    assert {key.lower() for key in data}.isdisjoint(_FORBIDDEN_KEYS)
    # No markup / raw response content of any kind survives.
    serialized = json.dumps(data)
    assert "<" not in serialized and ">" not in serialized


@pytest.mark.parametrize("bad_key", [
    "body", "body_prefix", "html", "raw_body", "cookie", "authorization",
    "bearer", "token", "password", "secret", "headers", "response"])
def test_31_reload_rejects_forbidden_keys(bad_key):
    data = _obs().to_dict()
    data[bad_key] = "leak"
    with pytest.raises(ValueError):
        ObservedLinkObservation.from_dict(data)


# --------------------------------------------------------------------------- #
# 32-40  ObservedLinkSet invariants
# --------------------------------------------------------------------------- #

def test_32_set_frozen_and_observed_urls_order():
    link_set = _set(_obs_seq(3))
    with pytest.raises(Exception):
        link_set.truncated = True  # type: ignore[misc]
    assert link_set.observed_urls == (
        "https://carrier.test/apps/app0",
        "https://carrier.test/apps/app1",
        "https://carrier.test/apps/app2")


def test_33_set_autofills_binding_digest_and_roundtrips():
    link_set = _set(_obs_seq(2))
    assert _is_hex64(link_set.set_binding_digest)
    reloaded = ObservedLinkSet.from_dict(link_set.to_dict())
    assert reloaded == link_set
    assert reloaded.set_binding_digest == link_set.set_binding_digest


def test_34_set_rejects_cross_source_observation():
    a = _obs(observation_index=0)  # source_result_id res-1
    b = _obs(source_result_id="res-2", source_result_digest=H2,
             observation_index=1, observed_url="https://carrier.test/apps/z")
    with pytest.raises(ValueError):
        _set((a, b))


def test_35_set_requires_contiguous_indices():
    seq = _obs_seq(2)
    with pytest.raises(ValueError):
        _set((seq[1], seq[0]))  # indices become [1, 0]


def test_36_set_rejects_duplicate_urls():
    a = _obs(observation_index=0, observed_url="https://carrier.test/dup")
    b = _obs(observation_index=1, observed_url="https://carrier.test/dup")
    with pytest.raises(ValueError):
        _set((a, b))


def test_37_set_bounded_max_links():
    too_many = _obs_seq(MAX_OBSERVED_LINKS + 1)
    with pytest.raises(ValueError):
        _set(too_many)


def test_38_set_binding_digest_detects_membership_change():
    link_set = _set(_obs_seq(2))
    data = link_set.to_dict()
    data["observations"] = data["observations"][:1]  # drop one, stale set digest
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


def test_39_set_binding_digest_value_tamper_rejected():
    data = _set(_obs_seq(2)).to_dict()
    data["set_binding_digest"] = H2
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("bad_key", ["body", "html", "cookie", "authorization"])
def test_40_set_reload_rejects_forbidden_keys_and_bad_shape(bad_key):
    data = _set(_obs_seq(1)).to_dict()
    data[bad_key] = "leak"
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)
    shape = _set(_obs_seq(1)).to_dict()
    shape["observations"] = "not-a-list"
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(shape)


# --------------------------------------------------------------------------- #
# 41-48  build_observed_link_set factory
# --------------------------------------------------------------------------- #

def test_41_factory_builds_bound_set_from_structured():
    structured = _structured(
        link_urls=("https://carrier.test/apps/contacts",
                   "https://carrier.test/apps/memories"))
    link_set = build_observed_link_set(
        structured, source_result_digest=H2, scope_fingerprint=H3)
    assert link_set.program_id == "13291"
    assert link_set.scope_fingerprint == H3
    assert link_set.source_result_digest == H2
    assert link_set.source_url_digest == H
    assert link_set.mission_id == "msn-1"
    assert link_set.observed_urls == (
        "https://carrier.test/apps/contacts",
        "https://carrier.test/apps/memories")
    assert all(o.link_kind == "html_href" for o in link_set.observations)
    assert [o.observation_index for o in link_set.observations] == [0, 1]


def test_42_factory_preserves_http_form_link_as_http():
    # Phase 80 repro at the factory level: an observed http:// app URL persists
    # as http://, never silently upgraded.
    structured = _structured(link_urls=("http://apps.nextcloud.com/apps/example",))
    link_set = build_observed_link_set(
        structured, source_result_digest=H2, scope_fingerprint=H3)
    assert link_set.observed_urls == ("http://apps.nextcloud.com/apps/example",)
    assert link_set.observations[0].observed_url.startswith("http://")
    assert not link_set.observations[0].observed_url.startswith("https://")


def test_43_factory_merges_links_and_xhr_dedup():
    structured = _structured(
        link_urls=("https://carrier.test/a", "https://carrier.test/b"),
        xhr_urls=("https://carrier.test/b", "https://carrier.test/c"))
    link_set = build_observed_link_set(
        structured, source_result_digest=H2, scope_fingerprint=H3)
    assert link_set.observed_urls == (
        "https://carrier.test/a", "https://carrier.test/b",
        "https://carrier.test/c")
    kinds = [o.link_kind for o in link_set.observations]
    assert kinds == ["html_href", "html_href", "xhr_reference"]


@pytest.mark.parametrize("kwargs", [
    dict(source_result_digest="nothex", scope_fingerprint=H3),
    dict(source_result_digest=H2, scope_fingerprint="nothex"),
])
def test_44_factory_rejects_bad_digests(kwargs):
    structured = _structured(link_urls=("https://carrier.test/a",))
    with pytest.raises(ValueError):
        build_observed_link_set(structured, **kwargs)


def test_45_factory_rejects_missing_provenance():
    structured = _structured(link_urls=("https://carrier.test/a",),
                             program_id="")
    with pytest.raises(ValueError):
        build_observed_link_set(
            structured, source_result_digest=H2, scope_fingerprint=H3)


@pytest.mark.parametrize("channel", ["link_urls", "xhr_urls"])
def test_46_factory_skips_non_roundtrip_urls(channel):
    # An unsafe member must not discard valid neighbors or consume an index.
    structured = _structured(**{channel: (
        "https://carrier.test/ok", "https://carrier.test/x#frag",
        "https://user:pass@carrier.test/y", "https://carrier.test/\\evil",
        "https://carrier.test/after", "https://carrier.test/ok")})
    link_set = build_observed_link_set(
        structured, source_result_digest=H2, scope_fingerprint=H3)
    assert link_set.observed_urls == (
        "https://carrier.test/ok", "https://carrier.test/after")
    assert tuple(obs.observation_index for obs in link_set.observations) == (0, 1)
    assert ObservedLinkSet.from_dict(link_set.to_dict()) == link_set
    assert link_set.truncated is False


def test_47_factory_truncates_and_flags():
    urls = tuple(f"https://carrier.test/a{i}" for i in range(MAX_OBSERVED_LINKS + 5))
    structured = _structured(link_urls=urls)
    link_set = build_observed_link_set(
        structured, source_result_digest=H2, scope_fingerprint=H3)
    assert link_set.truncated is True
    assert len(link_set.observations) == MAX_OBSERVED_LINKS


def test_48_factory_empty_links_yields_bound_empty_set():
    structured = _structured()
    link_set = build_observed_link_set(
        structured, source_result_digest=H2, scope_fingerprint=H3)
    assert link_set.observations == ()
    assert link_set.truncated is False
    # Still fully provenance-bound and reloadable.
    assert ObservedLinkSet.from_dict(link_set.to_dict()) == link_set


# --------------------------------------------------------------------------- #
# 49-53  ObservedLinkStore persist / reload / validate
# --------------------------------------------------------------------------- #

def test_49_store_save_load_roundtrip(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    link_set = _set(_obs_seq(3))
    path = store.save(link_set)
    assert path.endswith(f"{link_set.source_result_digest}.json")
    loaded = store.load(link_set.source_result_digest)
    assert loaded == link_set


def test_50_store_load_missing_returns_none(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    assert store.load(H2) is None


def test_51_store_keyed_isolation_two_sources(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    set_a = _set(_obs_seq(1))  # source_result_digest H
    set_b = _set((_obs(source_result_id="res-2", source_result_digest=H2,
                       observed_url="https://carrier.test/apps/other"),),
                 source_result_id="res-2", source_result_digest=H2)
    store.save(set_a)
    store.save(set_b)
    assert store.load(H).source_result_id == "res-1"
    assert store.load(H2).source_result_id == "res-2"
    assert store.load(H).observed_urls != store.load(H2).observed_urls


def test_52_store_load_rejects_corrupted_file(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    link_set = _set(_obs_seq(1))
    path = store.save(link_set)
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    data["observations"][0]["observed_url"] = "https://carrier.test/tampered"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    with pytest.raises(ValueError):
        store.load(link_set.source_result_digest)


def test_53_store_rejects_digest_key_mismatch(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    link_set = _set(_obs_seq(1))  # digest H
    # Write the H-bound record under the H2 filename.
    with open(store.path_for(H2), "w", encoding="utf-8") as handle:
        json.dump(link_set.to_dict(), handle)
    with pytest.raises(ValueError):
        store.load(H2)


# --------------------------------------------------------------------------- #
# End-to-end pipeline scaffolding (HTTP intercepted; no network)
# --------------------------------------------------------------------------- #

PROGRAM = "phase82-carrier"
URL = "https://carrier.test/approved"


class _Response:
    status_code = 200
    headers = {"Server": "fixture", "Content-Type": "text/html"}

    def __init__(self, body: bytes):
        self.body = body

    def iter_content(self, chunk_size):
        for start in range(0, len(self.body), chunk_size):
            yield self.body[start:start + chunk_size]

    def close(self):
        return None


def _auth(**changes):
    values = dict(program_id=PROGRAM, test_case_id="tc-carrier",
                  capability="http_get_evidence_check", hostname="carrier.test",
                  authorization_reference="approval-carrier",
                  allowed_paths=("/approved",), human_approval_recorded=True,
                  max_requests=1, expiration_epoch=int(time.time()) + 300)
    values.update(changes)
    return validate_live_authorization(**values)


def _mission(auth, *, salt="a"):
    plan = MissionPlan(
        derive_mission_id(PROGRAM, URL + salt, MissionProvenance.LIVE_REAL),
        PROGRAM, URL, "exact carrier.test scope", MissionProvenance.LIVE_REAL,
        {"max_requests": auth.max_requests}, ("operator stop",), "operator")
    state = create_live_mission_state(plan)
    for transition in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                       MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                       MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, transition, "fixture")
    return state


def _request(**changes):
    values = dict(
        request_id="req-carrier", bounded_plan_id="plan-carrier", program_id=PROGRAM,
        decision=DecisionType.APPROVED, reviewer="operator", decision_rationale="approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="authorized", title="carrier", description="read only",
        category="security_test_execution", priority="low", rationale="fixture",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "tc-carrier"},
        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "url", URL, PROGRAM)],
        authorized_scope_summary="https://carrier.test", applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "carrier"))
    values.update(changes)
    return ControlledResearchRequest(**values)


def _executor():
    scope = ScopeValidator()
    scope.load_scope(Scope(program_id=PROGRAM, in_scope=[ScopeAsset(value="carrier.test")]))
    return ControlledEvidenceExecutor([HttpGetEvidenceAdapter(scope_validator=scope)])


def _acquire(body: bytes):
    auth, request, executor = _auth(), _request(), _executor()
    with mock.patch("agent.http_get_evidence_adapter.requests.get",
                    return_value=_Response(body)) as get:
        status, evidence, audit = LiveValidationRunner(auth).run(
            URL, mission_state=_mission(auth), controlled_request=request,
            evidence_executor=executor)
    assert status == LiveValidationStatus.VERIFIED_LIVE.value
    get.assert_called_once()
    assert executor.last_evidence_result is not None
    return auth, request, executor, executor.last_evidence_result


def _real_scope_fingerprint() -> str:
    validator = ScopeValidator()
    validator.load_scope(Scope(
        program_id=PROGRAM, in_scope=[ScopeAsset(value="carrier.test")],
        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2))
    match = validator.match(PROGRAM, "carrier.test")
    assert match is not None
    return match.scope_snapshot_fingerprint


# --------------------------------------------------------------------------- #
# 54  MANDATORY CRITICAL REGRESSION TEST
# --------------------------------------------------------------------------- #

def test_54_critical_regression_bounded_durable_links_no_raw_body(tmp_path):
    """Bounded extraction -> durable ObservedLinkObservations; raw body gone.

    Synthetic HTML larger than the persisted 2 KiB preview, with concrete app
    links placed AFTER that preview boundary but WITHIN the carrier window,
    plus one http:// form link.  The carrier window equals the transport
    accept window, so anything acquired is carried whole and there is no
    "acquired but truncated" regime to exercise; the body stays inside the
    accept window.  Asserts:

      * https app links survive as durable observed links;
      * the http:// link persists as http:// (no silent upgrade -- Phase 80);
      * no raw HTML/body survives in the durable representation;
      * reload preserves URL + source binding + program + scope fingerprint +
        provenance; authorization is never implied.
    """
    # <html><body> + a comment large enough to push links past byte 2048.
    pre = b"<html><body><!--" + b"P" * 3000 + b"-->"
    assert len(pre) > 2048
    mid = (b'<a href="https://carrier.test/apps/contacts">c</a>'
           b'<a href="https://carrier.test/apps/memories">m</a>'
           b'<a href="https://carrier.test/apps/spreed">s</a>'
           b'<a href="http://carrier.test/apps/example">e</a>')
    # Filler keeps the body well inside the transport accept window.
    cap = HttpGetEvidenceAdapter.MAX_RESPONSE_SIZE
    gap = b"z" * 4096
    body = pre + mid + gap
    assert len(body) < cap
    # The app links begin past the 2 KiB durable preview but inside the window.
    assert body.index(b"/apps/contacts") > 2048
    assert body.index(b"/apps/contacts") < cap

    auth, request, executor, result = _acquire(body)

    # The legacy durable 2 KiB preview cannot see the app links -- exactly the
    # Phase 81 blocker this phase resolves.
    previews = [line for line in result.evidence_collected
                if line.startswith("Body preview ")]
    assert previews and "/apps/" not in previews[0]

    mission = _mission(auth)
    structured = executor.retain_bounded_input(
        result, request, mission_id=mission.plan.mission_id,
        authorization_id=auth.auth_id)
    assert isinstance(structured, StructuredBodyObservations)
    # Carrier destroyed after decomposition.
    assert executor.last_evidence_result.discovery_input is None

    scope_fp = _real_scope_fingerprint()
    assert _is_hex64(scope_fp)
    source_digest = hashlib.sha256(result.result_id.encode("utf-8")).hexdigest()

    link_set = build_observed_link_set(
        structured, source_result_digest=source_digest, scope_fingerprint=scope_fp)

    observed = set(link_set.observed_urls)
    # Within-carrier https app links survived durably.
    assert "https://carrier.test/apps/contacts" in observed
    assert "https://carrier.test/apps/memories" in observed
    assert "https://carrier.test/apps/spreed" in observed
    # http:// preserved verbatim (never upgraded to https).
    assert "http://carrier.test/apps/example" in observed
    assert "https://carrier.test/apps/example" not in observed

    # No raw HTML / body / filler leaks into the durable representation.
    serialized = json.dumps(link_set.to_dict())
    for needle in ("<a href", "<html", "-->", "z" * 64, "P" * 64):
        assert needle not in serialized

    # Persist -> reload -> validate.
    store = ObservedLinkStore(str(tmp_path))
    store.save(link_set)
    reloaded = store.load(source_digest)
    assert reloaded == link_set
    for obs in reloaded.observations:
        assert obs.program_id == PROGRAM
        assert obs.scope_fingerprint == scope_fp
        assert obs.source_result_digest == source_digest
        assert obs.mission_id == mission.plan.mission_id
        assert obs.authorization_id == auth.auth_id
        assert obs.controlled_request_id == structured.controlled_request_id
        assert obs.authorization_implied is False
        # Each URL still round-trips through the existing sanitizer.
        from agent.dynamic_discovery import _sanitize_url
        assert _sanitize_url(obs.observed_url) == obs.observed_url
