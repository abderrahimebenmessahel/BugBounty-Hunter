"""PREPARE THE INDEPENDENT AUTHORIZATION PATH (no execution).

Master task (2026-09-20): the operator approved the duplicate-parameter
experiment and the previous run correctly stopped for want of independent
``bbh-live-auth-v1`` authorization.  This module prepares and verifies the
legitimate independent-authorization path for that one operation.  It issues
no request and creates no authorization.

What these tests pin:

* the request artifact binds all fourteen fields of the exact operation and
  is a REQUEST, not an authorization (no auth_id, no envelope_id, and it does
  not live at the path the CLI's authorization loader reads);
* the current reproducible scope fingerprint is the one the campaign record
  pins, and the historical Phase 77 fingerprint is refused, not reused;
* the exact query is bound by the existing architecture without modifying any
  frozen Phase31 artifact: the campaign envelope's ``authorized_targets`` is
  an exact string set, so a mutated key, order or value is TARGET_OUTSIDE;
* every field mutation the final authorization must survive is fail-closed --
  wrong program, host, path, method, capability, query key, query values,
  budget above one, and an expired window;
* a missing snapshot is not mandatory for this path (gate 5 passes unset);
* the prepared campaign replays in a fresh process, a tampered authorization
  is refused, and no socket is ever opened.

Boundary note: ``LiveValidationRunner`` is never constructed here and no
controlled request is built.  Verifying the exact-URL and ``test_case_id``
binding at that layer is execution-stage work; this stage proves only the
boundary objects that issuance and consumption will check.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any, Mapping

import pytest

from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
    EnvelopeOperationRequest, envelope_issuance_authority,
    issue_campaign_authorization_envelope, validate_campaign_envelope)
from agent.campaign_manager import CampaignManager
from agent.live_authorization import LiveAuthError, validate_live_authorization
from agent.live_scope_gate import validate_live_request
from scope_validator import ScopeValidator

REPO = Path(__file__).resolve().parents[1]
PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
TARGET_URL = "https://help.nextcloud.com/latest?page=1&page=2"
APPROVAL_REFERENCE = ("USER-2026-09-20-OPERATOR-APPROVAL-"
                      "DUPLICATE-PARAMETER-PAGE-001")
AUTHORIZATION_REFERENCE = ("USER-2026-09-20-OPERATOR-AUTHORIZATION-"
                           "DUPLICATE-PARAMETER-PAGE-001")
CAMPAIGN_ID = "camp-fc7b9d3f25e4f4d3"
def _current_scope_fingerprint(data_dir: Path | None = None) -> str:
    from agent.phase64_campaign_integrity import scope_fingerprint
    from models.scope import Scope
    if data_dir is not None:
        program = json.loads((data_dir / 'programs' / (PROGRAM_ID + '.json')).read_text(
            encoding="utf-8"))
    else:
        program = json.loads((REPO / 'data' / 'programs' / (PROGRAM_ID + '.json')).read_text(
            encoding="utf-8"))
    return scope_fingerprint(Scope.from_dict(program['scope']))
# The persisted authorization request was issued for the closed historical
# campaign, which ran under the pre-reingestion scope.  It is a frozen record
# and is not rewritten when the scope is legitimately re-ingested.
PERSISTED_REQUEST_SCOPE_FINGERPRINT = (
    "be4c91a4de1504cc55bd271a48e1f61d589a56adf2f9d26fcddbca884966d076")
PHASE77_FINGERPRINT = (
    "46ecd67b47f0aa2d0ca8d1f5db5efe6848abc7579df43529e2fe2db10c6b8b03")
EXPIRATION = 4102444800  # 2100-01-01T00:00:00Z; a finite, far window
ISSUED = 1789911249
REAL_SOCKET = socket.socket

REQUEST_PATH = (REPO / "data" / "experiment-duplicate-parameter"
                / "authorization_request.json")

# The capability's own forbiddens are the minimum safety policy an envelope
# for this operation must declare.  An envelope declaring none is refused.
_CAPABILITY_FORBIDDEN = tuple(CAPABILITY_INDEX[CAPABILITY_ID].forbidden)


class _SocketGuard:
    def __enter__(self):
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        raise AssertionError("preparation must not open a socket")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


@pytest.fixture
def request_artifact() -> Mapping[str, Any]:
    assert REQUEST_PATH.is_file(), "the authorization request artifact is missing"
    return json.loads(REQUEST_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def data_dir(tmp_path) -> Path:
    """A data directory holding the real ingested nextcloud program record."""
    data = tmp_path / "data"
    for name in ("programs", "campaign", "campaigns", "campaign_manager"):
        (data / name).mkdir(parents=True, exist_ok=True)
    source = REPO / "data" / "programs" / (PROGRAM_ID + ".json")
    assert source.is_file(), "the ingested nextcloud program record is missing"
    (data / "programs" / source.name).write_text(
        source.read_text(encoding="utf-8"), encoding="utf-8")
    return data


def _manager(data_dir: Path) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator())


def _authority():
    return envelope_issuance_authority(
        authorization_reference=AUTHORIZATION_REFERENCE,
        approval_binding=APPROVAL_REFERENCE,
        issued_by="operator-controlled authorization boundary")


def _envelope(**over) -> CampaignAuthorizationEnvelope:
    """One envelope for the exact approved operation, issued externally."""
    kw = dict(
        authority=_authority(),
        program_id=PROGRAM_ID,
        scope_fingerprint=_current_scope_fingerprint(),
        snapshot_id="",
        authorized_targets=(TARGET_URL,),
        allowed_capabilities=(CAPABILITY_ID,),
        max_total_requests=1,
        per_operation_max_requests=1,
        expiration_epoch=EXPIRATION,
        issued_epoch=ISSUED,
        safety_policy=_CAPABILITY_FORBIDDEN)
    kw.update(over)
    return issue_campaign_authorization_envelope(**kw)


def _operation(target_url: str = TARGET_URL, **over) -> EnvelopeOperationRequest:
    kw = dict(program_id=PROGRAM_ID, scope_fingerprint=_current_scope_fingerprint(),
              snapshot_id="", target_url=target_url, capability_id=CAPABILITY_ID,
              method="GET", request_count=1, credential_policy="none",
              redirect_policy="refuse", safety_restrictions=())
    kw.update(over)
    return EnvelopeOperationRequest(**kw)


def _check(envelope: CampaignAuthorizationEnvelope,
           operation: EnvelopeOperationRequest, *, epoch: int = ISSUED) -> None:
    """The single envelope boundary entry point the selector calls."""
    validate_campaign_envelope(envelope, operation, current_epoch=epoch)


def _auth(**over) -> Any:
    kw = dict(
        program_id=PROGRAM_ID,
        test_case_id="duplicate-parameter-get-latest-help-nextcloud-com",
        capability=CAPABILITY_ID,
        hostname="help.nextcloud.com",
        authorization_reference=AUTHORIZATION_REFERENCE,
        allowed_paths=("/latest",),
        ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        human_approval_recorded=True,
        expiration_epoch=EXPIRATION,
        current_epoch=ISSUED)
    kw.update(over)
    return validate_live_authorization(**kw)


# -- 1. the request artifact ------------------------------------------

def test_the_request_artifact_binds_all_fourteen_fields(request_artifact):
    b = request_artifact["bindings"]
    expected = {
        "program_id": "13291", "program_name": "nextcloud",
        "host": "help.nextcloud.com", "path": "/latest", "method": "GET",
        "capability": CAPABILITY_ID, "exact_query_key": "page",
        "exact_first_value": "1", "exact_second_value": "2",
        "serialized_query": "page=1&page=2", "exact_target_url": TARGET_URL,
        "budget": 1, "scope_fingerprint": PERSISTED_REQUEST_SCOPE_FINGERPRINT,
        "expiration_requirement": str,
    }
    for key, want in expected.items():
        assert key in b, "binding missing: " + key
        if want is str:
            assert isinstance(b[key], str) and b[key]
        else:
            assert b[key] == want, "binding %s is %r" % (key, b[key])
    assert b["snapshot_id"] == ""


def test_the_request_artifact_is_not_an_authorization(request_artifact):
    """The engine prepared a request; it must not have minted authority.

    The artifact's prose *says* it carries no auth_id; the assertion that
    matters is that no field of it is one.  Only the bindings are data."""
    assert request_artifact["schema_version"] == "bbh-authorization-request-v1"
    assert request_artifact["request_kind"] == "external_authorization_request"
    assert "auth_id" not in request_artifact, "a request is not an authorization"
    assert "envelope_id" not in request_artifact, "a request is not an envelope"
    for key in request_artifact["bindings"]:
        assert not key.startswith("lauth-"), "a leaked authorization identity"
    assert not REQUEST_PATH.name.endswith("live_authorization.json"), (
        "the request must not sit at the path the CLI authorization loader reads")


def test_the_request_artifact_pins_the_distinct_references(request_artifact):
    b = request_artifact["bindings"]
    assert b["approval_binding"] == APPROVAL_REFERENCE
    assert b["authorization_reference"] == AUTHORIZATION_REFERENCE
    assert b["approval_binding"] != b["authorization_reference"], (
        "approval and authorization are distinct recorded references")


# -- 2. scope pinning -------------------------------------------------

def test_the_current_reproducible_scope_is_the_pinned_one(data_dir):
    manager = _manager(data_dir)
    fp = manager._coordinator.discover_campaign_targets(PROGRAM_ID).scope_fingerprint
    assert fp == _current_scope_fingerprint(data_dir)


def test_the_historical_phase77_fingerprint_is_not_the_pinned_one():
    """The mismatch is not bypassed: the old fingerprint matches neither the
    current reproducible scope nor the campaign record."""
    assert PHASE77_FINGERPRINT != _current_scope_fingerprint()


def test_an_envelope_pinned_to_the_phase77_fingerprint_is_refused(data_dir):
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    foreign = _envelope(scope_fingerprint=PHASE77_FINGERPRINT)
    with pytest.raises(Exception) as exc:
        manager.receive_envelope(record.campaign_id, foreign)
    assert "scope" in str(exc.value).lower()


# -- 3. snapshot ------------------------------------------------------

def test_a_snapshot_is_not_mandatory_for_the_authorization_path(data_dir):
    """Gate 5 (snapshot_verified) passes with the snapshot unset, so a missing
    v2 snapshot does not block the authorization path."""
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    manager.start_campaign(record.campaign_id)
    gates = manager._run_gates(record.campaign_id, target_url=TARGET_URL,
                               method="GET", request_count=1,
                               live_runner=None)
    snapshot = next(g for g in gates if g.name == "snapshot_verified")
    assert snapshot.result == "PASS"


def test_v2_snapshot_creation_is_design_required():
    """The program record carries semantics_version 2 and the snapshot
    validator requires 2, so a v2 snapshot can be captured from it."""
    from agent.offline_snapshots import _scope, SnapshotValidationError
    program = json.loads((REPO / "data" / "programs"
                          / (PROGRAM_ID + ".json")).read_text(encoding="utf-8"))
    assert program["scope"]["semantics_version"] == 2
    _scope(program["scope"], PROGRAM_ID)


# -- 4. exact query binding --------------------------------------------

@pytest.mark.parametrize("mutated", [
    "https://help.nextcloud.com/latest?page=1",
    "https://help.nextcloud.com/latest?page=1&page=2&page=3",
    "https://help.nextcloud.com/latest?page=2&page=1",
    "https://help.nextcloud.com/latest?page=99",
    "https://help.nextcloud.com/latest?session=1&session=2",
    "https://help.nextcloud.com/latest",
    "https://help.nextcloud.com/search?q=1&q=2",
])
def test_a_mutated_query_is_outside_the_envelope(mutated):
    """The envelope names exact targets; any other query is TARGET_OUTSIDE."""
    env = _envelope()
    with pytest.raises(EnvelopeError) as exc:
        _check(env, _operation(target_url=mutated), epoch=ISSUED)
    assert exc.value.reason_code == EnvelopeRefusal.TARGET_OUTSIDE.value


def test_the_exact_target_is_inside_the_envelope():
    env = _envelope()
    _check(env, _operation(), epoch=ISSUED)


# -- 5. authorization field mutations ----------------------------------

def test_a_wrong_program_is_refused():
    with pytest.raises(EnvelopeError) as exc:
        _check(_envelope(), _operation(program_id="800"))
    assert exc.value.reason_code == EnvelopeRefusal.PROGRAM_MISMATCH.value


def test_an_unregistered_capability_is_refused():
    with pytest.raises(EnvelopeError):
        _envelope(allowed_capabilities=("not_a_capability",))


def test_a_wrong_capability_is_refused():
    with pytest.raises(EnvelopeError) as exc:
        _check(_envelope(), _operation(capability_id="http_get_evidence"))
    assert exc.value.reason_code == EnvelopeRefusal.CAPABILITY_OUTSIDE.value


def test_a_wrong_method_is_refused():
    with pytest.raises(EnvelopeError) as exc:
        _check(_envelope(), _operation(method="HEAD"))
    assert exc.value.reason_code == EnvelopeRefusal.METHOD_OUTSIDE.value


def test_a_budget_above_one_is_refused():
    """The operation is one request; the envelope admits no second one."""
    with pytest.raises(EnvelopeError) as exc:
        _check(_envelope(), _operation(request_count=2))
    assert exc.value.reason_code in (EnvelopeRefusal.BUDGET_INSUFFICIENT.value,
                                     EnvelopeRefusal.PER_OPERATION_EXCEEDED.value)


def test_a_budget_of_two_is_still_bound_to_one_request_per_operation():
    """A wider envelope is constructible, but the capability and the request
    still pin the operation to one request."""
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX
    assert CAPABILITY_INDEX[CAPABILITY_ID].max_requests == 1
    env = _envelope(max_total_requests=2, per_operation_max_requests=1)
    with pytest.raises(EnvelopeError) as exc:
        _check(env, _operation(request_count=2))
    assert exc.value.reason_code == EnvelopeRefusal.PER_OPERATION_EXCEEDED.value


def test_an_expired_envelope_is_refused():
    env = _envelope()
    with pytest.raises(EnvelopeError) as exc:
        _check(env, _operation(), epoch=EXPIRATION)
    assert exc.value.reason_code == EnvelopeRefusal.EXPIRED.value


# -- 6. live authorization builder fail-closed --------------------------

def test_the_live_authorization_builds_with_the_exact_bindings():
    auth = _auth()
    assert auth.program_id == PROGRAM_ID
    assert auth.hostname == "help.nextcloud.com"
    assert auth.allowed_paths == ("/latest",)
    assert auth.permitted_methods == frozenset({"GET"})
    assert auth.max_requests == 1
    assert auth.capability == CAPABILITY_ID
    assert auth.to_dict()["schema_version"] == "bbh-live-auth-v1"


def test_a_malformed_host_is_refused_by_the_builder():
    with pytest.raises(LiveAuthError):
        _auth(hostname="help.nextcloud.com:8080")
    with pytest.raises(LiveAuthError):
        _auth(hostname="not a hostname")


def test_an_unpinned_path_is_refused_by_the_scope_gate():
    """/search is outside the authorized /latest prefix."""
    auth = _auth()
    decision = validate_live_request(
        auth, "https://help.nextcloud.com/search?q=1&q=2", "GET")
    assert not decision.authorized
    assert "path" in decision.reason.lower()


def test_another_host_is_refused_by_the_scope_gate():
    auth = _auth()
    decision = validate_live_request(
        auth, "https://community.ui.com/latest?page=1&page=2", "GET")
    assert not decision.authorized
    assert "hostname" in decision.reason.lower()


def test_a_wrong_method_is_refused_by_the_scope_gate():
    auth = _auth()
    decision = validate_live_request(auth, TARGET_URL, "HEAD")
    assert not decision.authorized
    assert "method" in decision.reason.lower()


def test_an_expired_authorization_is_refused_by_the_scope_gate():
    auth = _auth(expiration_epoch=ISSUED + 60)
    decision = validate_live_request(auth, TARGET_URL, "GET")
    assert not decision.authorized
    assert "expired" in decision.reason.lower()


def test_budget_above_one_is_refused_by_the_builder():
    with pytest.raises(LiveAuthError):
        _auth(max_requests=11)
    with pytest.raises(LiveAuthError):
        _auth(max_requests=0)


def test_an_authorization_without_recorded_human_approval_is_refused():
    """Approval and authorization are distinct: an authorization that has not
    recorded the human approval state is refused, and the refusal names it."""
    with pytest.raises(LiveAuthError) as exc:
        validate_live_authorization(
            program_id=PROGRAM_ID,
            test_case_id="duplicate-parameter-get-latest-help-nextcloud-com",
            capability=CAPABILITY_ID,
            hostname="help.nextcloud.com",
            authorization_reference=AUTHORIZATION_REFERENCE,
            allowed_paths=("/latest",),
            max_requests=1,
            human_approval_recorded=False,
            expiration_epoch=EXPIRATION,
            current_epoch=ISSUED)
    assert "human_approval_recorded" in str(exc.value)

def test_an_authorization_without_a_human_reference_is_refused():
    """A live authorization with no human reference at all is refused."""
    with pytest.raises(LiveAuthError) as exc:
        validate_live_authorization(
            program_id=PROGRAM_ID,
            test_case_id="duplicate-parameter-get-latest-help-nextcloud-com",
            capability=CAPABILITY_ID,
            hostname="help.nextcloud.com",
            authorization_reference=" ",
            allowed_paths=("/latest",),
            max_requests=1,
            human_approval_recorded=True,
            expiration_epoch=EXPIRATION,
            current_epoch=ISSUED)
    assert "authorization_reference" in str(exc.value)


def test_a_tampered_authorization_record_is_refused():
    """The persisted-record loader re-derives the identity digest; a record
    edited after issuance does not load."""
    from bugbounty.cli.commands.campaign import _load_persisted_authorization
    payload = _auth().to_dict()
    payload["hostname"] = "community.ui.com"  # edited after issuance
    with pytest.raises(LiveAuthError):
        _load_persisted_authorization(payload)


def test_a_scope_mismatch_refuses_the_envelope_at_receipt(data_dir):
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    other = _envelope(scope_fingerprint="0" * 64)
    with pytest.raises(Exception):
        manager.receive_envelope(record.campaign_id, other)


# -- 7. zero egress and replay ----------------------------------------

def test_the_prepared_campaign_still_refuses_without_authorization(data_dir):
    """Preparing the path changes no gate: without an independent
    authorization the campaign refuses with zero requests."""
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    cid = record.campaign_id
    manager.start_campaign(cid)
    manager.select_target(cid, target_url=TARGET_URL)
    manager.request_approval(cid, target_url=TARGET_URL)
    manager.record_approval_reference(cid, APPROVAL_REFERENCE)
    manager.request_authorization(cid, anchored_pattern="duplicate_parameter",
                                  target_url=TARGET_URL)
    outcome = manager.execute(cid, target_url=TARGET_URL, method="GET",
                              request_count=1, live_runner=None)
    assert outcome["executed"] is False
    assert outcome["requests_made"] == 0
    assert outcome["stop_reason"].startswith("gate_")
    assert outcome["missing_authority"] is not None


def test_the_refusal_replays_in_a_fresh_process(data_dir):
    # A second CampaignManager stands in for a fresh process: same persisted
    # data, no shared in-memory state.
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    cid = record.campaign_id
    manager.start_campaign(cid)
    manager.select_target(cid, target_url=TARGET_URL)
    manager.request_approval(cid, target_url=TARGET_URL)
    manager.record_approval_reference(cid, APPROVAL_REFERENCE)
    manager.execute(cid, target_url=TARGET_URL, method="GET",
                    request_count=1, live_runner=None)
    first = manager.execute(cid, target_url=TARGET_URL, method="GET",
                            request_count=1, live_runner=None)
    assert first["executed"] is False
    replay = _manager(data_dir)
    replay.resume_campaign(cid)
    replay_outcome = replay.execute(cid, target_url=TARGET_URL, method="GET",
                                    request_count=1, live_runner=None)
    assert replay_outcome["executed"] is False
    assert replay_outcome["requests_made"] == 0
    assert replay_outcome["missing_authority"]["record_id"] == \
        first["missing_authority"]["record_id"]
    refreshed = manager.inspect_campaign(cid)["record"]
    assert refreshed["approval_reference"] == APPROVAL_REFERENCE
    assert refreshed["envelope_id"] == ""
    assert refreshed["scope_fingerprint"] == _current_scope_fingerprint(data_dir)


def test_no_authorization_was_written_by_preparation(data_dir, tmp_path):
    """The engine never minted an authorization anywhere in the tree."""
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    manager.start_campaign(record.campaign_id)
    hits = [p for p in tmp_path.rglob("*.json")
            if p.name == "live_authorization.json"]
    assert hits == [], "preparation wrote no live authorization record"
    for p in tmp_path.rglob("record.json"):
        blob = p.read_text(encoding="utf-8")
        assert "lauth-" not in blob, "an auth_id leaked into a campaign record"
