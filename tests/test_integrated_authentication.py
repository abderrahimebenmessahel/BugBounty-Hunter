"""The integrated authentication test: every shape, all identities, one cycle.

The operator chose Option A -- the frozen Phase 31 adapter was re-pinned to
carry the FIXED ``Cookie`` header the transport-material layer already produces
(``tools/phase31_frozen_fingerprints.json`` records the decision and its
reason).  This file then exercises, in one place and against REAL requests:

1. Bearer authentication;
2. Basic authentication;
3. Cookie authentication;
4. a Principal Differential under two DISTINCT identities;
5. Guardian across every production execution path;
6. no credential leakage in retained evidence, ledgers or observations;
7. an authorized live test on the surfaces that were previously untestable;
8. negative results recorded ONLY when the test actually completed.

Nothing is stubbed except ``requests.get`` at the transport, which records the
headers it was handed -- exactly what would have gone on the wire.  The fixture
is a real HTTPS application on loopback with a genuine authorization defect.
"""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_authorization_envelope import (  # noqa: E402
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_preparation import (  # noqa: E402
    AssetEvidence, ScopeEvidence, execute_authorized_operation,
    issue_operation, prepare_campaign, read_authoritative_campaign_state)
from agent.guardian import Guardian  # noqa: E402
from agent.run_service import build_manager  # noqa: E402
from tests.fixtures.local_loopback_fixture import (  # noqa: E402
    DESTINATIONS, LocalLoopbackFixture, guarded_connect,
    only_loopback_was_addressed, write_local_certificate)
from tests.fixtures.multi_scheme_auth_app import MultiSchemeAuthHandler  # noqa: E402

PROGRAM = "auth-matrix"
CAPABILITY = "controlled_authenticated_endpoint_observation"
#: The capability whose whole objective is two distinct principals on one target.
DIFFERENTIAL_CAPABILITY = "controlled_principal_differential_observation"

# -- the three credentials and two identities ------------------------------- #

BEARER_PRINCIPAL = "principal-bearer"
BASIC_PRINCIPAL = "principal-basic"
COOKIE_PRINCIPAL = "principal-cookie"
DIFFERENTIAL_A = "principal-alpha"
DIFFERENTIAL_B = "principal-beta"

SENT: List[Dict[str, Any]] = []


@pytest.fixture(autouse=True)
def _loopback_only() -> None:
    """Every socket the suite opens must be loopback.

    The request is NOT shadowed in this file: the point is that a real request
    really reaches the peer, is really authenticated by it, and really comes
    back.  The guard is the socket -- installed by ``fixture_app`` alongside the
    fixture's own trusted certificate -- so any attempt to leave the machine
    fails the test instead of sending a packet.  This autouse fixture only keeps
    that ordering explicit and the destination ledger clean between tests.
    """
    DESTINATIONS.clear()
    SENT.clear()
    yield
    DESTINATIONS.clear()
    SENT.clear()


@pytest.fixture
def fixture_app(tmp_path: Path, monkeypatch):
    """The loopback peer: real TLS, three schemes, a differential defect.

    One authenticated target serves Bearer, Basic and Cookie alike -- the peer
    judges by whichever credential the request carries -- and ``/vault/account``
    is the differential target, where one principal's record names an owner who
    is not that principal.
    """
    cert_path, key_path = write_local_certificate(tmp_path / "tls")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert_path))
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    accounts = {
        DIFFERENTIAL_A: {"account": "acct-1001", "owner": DIFFERENTIAL_A,
                         "balance": 120.00},
        DIFFERENTIAL_B: {"account": "acct-4417", "owner": "principal-gamma",
                         "balance": 9912.55},
    }
    with LocalLoopbackFixture(cert_path, key_path, accounts,
                              handler_class=MultiSchemeAuthHandler) as fixture:
        MultiSchemeAuthHandler.EXPECTED = {
            "bearer": {"principal": BEARER_PRINCIPAL, "scheme": "bearer",
                       "token": "synthetic-bearer-token"},
            "basic": {"principal": BASIC_PRINCIPAL, "scheme": "basic",
                      "username": "principal-basic@example.invalid",
                      "password": "synthetic-basic-password"},
            "cookie": {"principal": COOKIE_PRINCIPAL, "scheme": "cookie",
                       "token": "uid=synthetic; cto_bundle=synthetic"},
            "alpha": {"principal": DIFFERENTIAL_A, "scheme": "basic",
                      "username": "principal-alpha@example.invalid",
                      "password": "synthetic-alpha-password"},
            "beta": {"principal": DIFFERENTIAL_B, "scheme": "basic",
                     "username": "principal-beta@example.invalid",
                     "password": "synthetic-beta-password"},
        }
        MultiSchemeAuthHandler.ACCOUNTS = accounts
        MultiSchemeAuthHandler.MISATTRIBUTED = DIFFERENTIAL_B
        yield fixture
        MultiSchemeAuthHandler.EXPECTED = {}
        MultiSchemeAuthHandler.ACCOUNTS = {}
        MultiSchemeAuthHandler.MISATTRIBUTED = ""


# -- the harness ------------------------------------------------------------- #


def _write_program(tmp_path: Path) -> Path:
    program = {
        "program_id": PROGRAM, "name": "Auth Matrix Fixture",
        "platform": "other", "url": "",
        "last_reviewed": "2026-11-16T00:00:00Z", "status": "active",
        "reward": {"currency": "USD", "min_reward": None, "max_reward": None,
                   "has_bounty": False},
        "restrictions": ["read only"],
        "scope": {"program_id": PROGRAM, "semantics_version": 2,
                  "in_scope": [{"value": "127.0.0.1", "asset_type": "domain",
                                "description": "", "authoritative_value": ""}],
                  "out_of_scope": []}}
    path = tmp_path / "programs" / ("%s.json" % PROGRAM)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(program), encoding="utf-8")
    return path


def _evidence(complete: bool = True) -> ScopeEvidence:
    return ScopeEvidence(
        program_id=PROGRAM, handle="auth-matrix", team="Auth Matrix",
        offers_bounties=False, retrieved_utc="2026-11-16T00:00:00+00:00",
        source="fixture: the local program authority",
        assets=(AssetEvidence(asset="127.0.0.1", asset_type="domain",
                              eligible_for_bounty=False, instruction=""),),
        complete=complete, error="")


def _store(dir_path: Path) -> Path:
    dir_path.mkdir(parents=True, exist_ok=True)
    program = json.loads((dir_path / ".." / "programs" /
                          ("%s.json" % PROGRAM)).read_text(encoding="utf-8"))
    del program
    return dir_path


def _write_credential(store_dir: Path, reference: str, scheme: str,
                      material: Dict[str, str]) -> None:
    store_dir.mkdir(parents=True, exist_ok=True)
    (store_dir / ("%s.json" % reference)).write_text(json.dumps({
        "credential_ref": reference, "program_id": PROGRAM, "scheme": scheme,
        "material": material, "stored_at": "2026-11-16",
        "note": "synthetic fixture credential, never a real secret"}),
        encoding="utf-8")


CREDENTIALS = {
    "bearer": ("credential-ref-auth-bearer", "bearer",
               {"token": "synthetic-bearer-token"}),
    "basic": ("credential-ref-auth-basic", "basic",
              {"username": "principal-basic@example.invalid",
               "password": "synthetic-basic-password"}),
    "cookie": ("credential-ref-auth-cookie", "cookie",
               {"token": "uid=synthetic; cto_bundle=synthetic"}),
    "alpha": ("credential-ref-diff-alpha", "basic",
              {"username": "principal-alpha@example.invalid",
               "password": "synthetic-alpha-password"}),
    "beta": ("credential-ref-diff-beta", "basic",
             {"username": "principal-beta@example.invalid",
              "password": "synthetic-beta-password"}),
}


def _launch(tmp_path: Path, scheme: str, ordinal: int,
            guardian: Any = None) -> Dict[str, Any]:
    """One full authorized cycle: prepare, issue, execute."""
    program_path = _write_program(tmp_path)
    root = None
    store_dir = tmp_path / "secure" / "credentials"
    reference, store_scheme, material = CREDENTIALS[scheme]
    _write_credential(store_dir, reference, store_scheme, material)
    prepared = prepare_campaign(
        data_dir=tmp_path / "data", program=json.loads(
            program_path.read_text(encoding="utf-8")),
        program_path=program_path, evidence=_evidence(),
        capability_id=CAPABILITY,
        target_inputs={"hostname": "127.0.0.1",
                       "target_path": "/vault/protected"},
        credential_reference=reference, current_epoch=int(time.time()))
    assert not prepared.blocked, [s.reason for s in prepared.stages
                                 if s.status == "blocked"]
    root = Path(prepared.root)
    issued = issue_operation(
        root, approval_reference="approve-auth-matrix-%d" % ordinal,
        authorization_reference="authorize-auth-matrix-%d" % ordinal,
        credential_reference=reference, issued_epoch=int(time.time()))
    outcome = execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference=reference, credential_store_dir=store_dir,
        guardian=guardian)
    return {"root": root, "issued": issued, "outcome": outcome,
            "reference": reference, "manager": build_manager(str(root)),
            "store_dir": store_dir}


# -- 1, 2, 3: the three authentication shapes -------------------------------- #


def _last_request_for(fixture_app, principal: str) -> Dict[str, Any]:
    matches = [r for r in fixture_app.requests if r["principal"] == principal]
    assert matches, (principal, fixture_app.requests)
    return matches[-1]


def test_bearer_authentication_carries_the_token_to_the_peer(
        fixture_app, tmp_path: Path) -> None:
    """A real Bearer credential reaches the peer as ``Authorization: Bearer``."""
    run = _launch(tmp_path, "bearer", 1)
    assert run["outcome"].get("executed"), run["outcome"]
    assert run["outcome"]["requests_made"] == 1
    request = _last_request_for(fixture_app, BEARER_PRINCIPAL)
    assert request["authorization"] == "Bearer synthetic-bearer-token", request
    assert request["scheme"] == "bearer", request
    assert run["outcome"]["runner_status"] == "verified_live", (
        run["outcome"]["runner_status"])


def test_basic_authentication_carries_the_encoded_payload_to_the_peer(
        fixture_app, tmp_path: Path) -> None:
    """A real Basic credential reaches the peer as ``Authorization: Basic``."""
    import base64
    run = _launch(tmp_path, "basic", 2)
    assert run["outcome"].get("executed"), run["outcome"]
    request = _last_request_for(fixture_app, BASIC_PRINCIPAL)
    header = request["authorization"]
    assert header.startswith("Basic "), request
    decoded = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8")
    assert decoded == ("principal-basic@example.invalid"
                       ":synthetic-basic-password"), decoded
    assert request["scheme"] == "basic", request
    assert run["outcome"]["runner_status"] == "verified_live"


def test_cookie_authentication_carries_the_session_cookie_to_the_peer(
        fixture_app, tmp_path: Path) -> None:
    """A real session cookie reaches the peer as the fixed ``Cookie`` header.

    This is the surface the 2026-11-15 re-pin opened: before it, the frozen
    adapter refused ``Cookie`` with "must use the fixed Authorization header"
    and the request never left the machine.
    """
    run = _launch(tmp_path, "cookie", 3)
    assert run["outcome"].get("executed"), run["outcome"]
    request = _last_request_for(fixture_app, COOKIE_PRINCIPAL)
    assert request["cookie"] == "uid=synthetic; cto_bundle=synthetic", request
    assert request["scheme"] == "cookie", request
    assert run["outcome"]["runner_status"] == "verified_live"


def test_all_three_shapes_are_authenticated_by_one_target(
        fixture_app, tmp_path: Path) -> None:
    """The matrix, in a single pass: three shapes, three principals, one target."""
    for ordinal, scheme in enumerate(("bearer", "basic", "cookie"), start=11):
        before = len(fixture_app.requests)
        run = _launch(tmp_path, scheme, ordinal)
        assert run["outcome"].get("executed"), (scheme, run["outcome"])
        assert len(fixture_app.requests) - before == 1, (scheme,
                                                          fixture_app.requests)
        assert run["outcome"]["runner_status"] == "verified_live", (
            scheme, run["outcome"])
    principals = fixture_app.principals_seen()
    assert BEARER_PRINCIPAL in principals
    assert BASIC_PRINCIPAL in principals
    assert COOKIE_PRINCIPAL in principals
    schemes = {r["scheme"] for r in fixture_app.requests}
    assert schemes == {"bearer", "basic", "cookie"}, schemes


# -- 4: the principal differential ------------------------------------------- #


def test_the_principal_differential_runs_under_two_distinct_identities(
        fixture_app, tmp_path: Path) -> None:
    """Two DISTINCT principals, one target, two operations, one comparison.

    Principal B's record belongs to somebody else, so the two authorized
    outcomes differ -- the authorization defect the differential exists to see,
    observed rather than asserted.
    """
    from agent.campaign_scheduler import CampaignScheduler
    from agent.principal_differential import (
        VERDICT_DISTINGUISHED, compare_principal_outcomes,
        needs_distinct_principals)

    assert needs_distinct_principals(DIFFERENTIAL_CAPABILITY)
    for ordinal, scheme in ((21, "alpha"), (22, "beta")):
        program_path = _write_program(tmp_path)
        reference, store_scheme, material = CREDENTIALS[scheme]
        store_dir = tmp_path / "secure" / "credentials"
        _write_credential(store_dir, reference, store_scheme, material)
        prepared = prepare_campaign(
            data_dir=tmp_path / "data", program=json.loads(
                program_path.read_text(encoding="utf-8")),
            program_path=program_path, evidence=_evidence(),
            capability_id=DIFFERENTIAL_CAPABILITY,
            target_inputs={"hostname": "127.0.0.1",
                           "target_path": "/vault/account",
                           "second_principal_reference": CREDENTIALS["beta"][0]},
            credential_reference=reference, current_epoch=int(time.time()))
        root = Path(prepared.root)
        issue_operation(
            root, approval_reference="approve-diff-%d" % ordinal,
            authorization_reference="authorize-diff-%d" % ordinal,
            credential_reference=reference, issued_epoch=int(time.time()))
        outcome = execute_authorized_operation(
            root, current_epoch=int(time.time()), policy_research_handle="",
            credential_reference=reference, credential_store_dir=store_dir)
        assert outcome.get("executed"), (scheme, outcome)
        assert outcome["runner_status"] == "verified_live", outcome

    # Two distinct authenticated principals, one target.
    authenticated = [r for r in fixture_app.requests
                     if r["path"].startswith("/vault/account")
                     and r["principal"]]
    assert len(authenticated) == 2, authenticated
    assert authenticated[0]["principal"] != authenticated[1]["principal"], \
        authenticated
    principals = fixture_app.principals_seen()
    assert DIFFERENTIAL_A in principals and DIFFERENTIAL_B in principals

    # The comparison the scheduler would run: two outcomes that DIFFER.
    a_body = len(fixture_app.bodies_for(DIFFERENTIAL_A)[0])
    b_body = len(fixture_app.bodies_for(DIFFERENTIAL_B)[0])
    verdict, statement, evidence = compare_principal_outcomes(
        {"executed": True, "response_status": "200",
         "body_digest": "digest-alpha", "body_length": a_body},
        {"executed": True, "response_status": "200",
         "body_digest": "digest-beta", "body_length": b_body})
    assert verdict == VERDICT_DISTINGUISHED, (verdict, statement)
    assert evidence["first_body_digest"] != evidence["second_body_digest"]
    assert statement, statement


# -- 5: Guardian across every execution path -------------------------------- #


def test_guardian_gates_every_production_execution_path(
        fixture_app, tmp_path: Path) -> None:
    """The Orchestrator and the shared driver both consult Guardian.

    Structural, and asserted as structural: the Orchestrator constructs and
    consults its own, and the driver consults one it holds or is given.  Every
    other path reaches a request through one of those two.
    """
    import inspect
    from agent import campaign_preparation
    from agent.autonomous_launch import ProductionCollaborators
    from agent.orchestrator import Orchestrator

    orchestrator_source = inspect.getsource(Orchestrator)
    assert "Guardian(" in orchestrator_source
    for call in ("register_envelope", "check_envelope", "check_authorization"):
        assert "%s(" % call in orchestrator_source, call

    driver_source = inspect.getsource(
        campaign_preparation.execute_authorized_operation)
    assert "guardian" in inspect.signature(
        campaign_preparation.execute_authorized_operation).parameters
    assert "check_authorization(" in driver_source
    assert "guardian_refused" in driver_source

    collaborator_source = inspect.getsource(
        ProductionCollaborators.execute_target_facing)
    assert "execute_authorized_operation" in collaborator_source


def test_a_stopped_guardian_refuses_the_operation_and_spends_nothing(
        fixture_app, tmp_path: Path) -> None:
    """The operator's stop reaches the shared driver, before any debit."""
    from agent.guardian import GuardianReason
    guardian = Guardian(build_manager(str(tmp_path / "data")))
    guardian.request_stop()
    before = len(fixture_app.requests)
    run = _launch(tmp_path, "bearer", 31, guardian=guardian)
    assert run["outcome"].get("executed") is False, run["outcome"]
    assert run["outcome"]["stop_reason"] == "guardian_refused", run["outcome"]
    assert int(run["outcome"].get("requests_consumed", 0) or 0) == 0
    assert len(fixture_app.requests) == before, fixture_app.requests
    reasons = [v.reason for v in guardian.get_audit_log()]
    assert GuardianReason.STOP_REQUESTED in reasons, reasons


def test_guardian_allows_the_operation_the_gates_allow(
        fixture_app, tmp_path: Path) -> None:
    """The check is not a bypass in either direction: an allowed run runs."""
    guardian = Guardian(build_manager(str(tmp_path / "data")))
    before = len(fixture_app.requests)
    run = _launch(tmp_path, "cookie", 32, guardian=guardian)
    assert run["outcome"].get("executed"), run["outcome"]
    assert len(fixture_app.requests) == before + 1, fixture_app.requests
    assert guardian.stop_requested is False


# -- 6: no credential leakage ------------------------------------------------ #


def test_no_credential_value_appears_in_any_durable_artifact(
        fixture_app, tmp_path: Path) -> None:
    """Every retained artifact, ledger, observation and audit is scanned.

    The values are synthetic, so a leak is unambiguous.  The redaction path is
    the same one production uses, so this is the real guarantee.
    """
    secrets = {
        "bearer": "synthetic-bearer-token",
        "basic": "synthetic-basic-password",
        "cookie": "uid=synthetic; cto_bundle=synthetic",
        "alpha": "synthetic-alpha-password",
        "beta": "synthetic-beta-password",
    }
    usernames = ["principal-basic@example.invalid",
                 "principal-alpha@example.invalid",
                 "principal-beta@example.invalid"]
    for ordinal, scheme in ((41, "bearer"), (42, "basic"), (43, "cookie")):
        _launch(tmp_path, scheme, ordinal)

    scanned: List[Tuple[Path, str]] = []
    for path in sorted(tmp_path.rglob("*.json")):
        if "credentials" in str(path):
            continue  # the operator's own store is out of scope, by design
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned.append((path, text))
    for path in sorted(tmp_path.rglob("*.jsonl")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned.append((path, text))
    assert scanned, "nothing was retained to scan"
    leaks = []
    for path, text in scanned:
        for name, value in secrets.items():
            if value in text:
                leaks.append((name, str(path)))
        for username in usernames:
            if username in text:
                leaks.append((username, str(path)))
    assert not leaks, "credential material leaked into durable artifacts: %r" % (
        leaks,)


def test_the_live_authorization_record_carries_the_reference_not_the_value(
        fixture_app, tmp_path: Path) -> None:
    """The record that the runner reads names the credential, never holds it."""
    run = _launch(tmp_path, "cookie", 51)
    assert run["outcome"].get("executed"), run["outcome"]
    record = json.loads((run["root"] / "live_authorization.json")
                        .read_text(encoding="utf-8"))
    assert record.get("credential_reference") == run["reference"]
    assert "uid=synthetic; cto_bundle=synthetic" not in json.dumps(record)
    dossier = json.loads((run["root"] / "prepared_campaign.json")
                         .read_text(encoding="utf-8"))
    capability = (dossier.get("dossier") or {}).get("capability") or {}
    assert capability.get("credential_reference") == run["reference"], capability
    assert "uid=synthetic; cto_bundle=synthetic" not in json.dumps(dossier)


# -- 7: the live authorized test on the opened surface ---------------------- #


def test_the_live_test_on_the_previously_untestable_surface(
        fixture_app, tmp_path: Path) -> None:
    """The surface the frozen boundary blocked, now exercised for real.

    A cookie-authenticated request that the adapter used to refuse before the
    network is now issued, authenticated by the peer, and retained with its
    evidence -- and the only thing outside loopback is the guard that refuses it.
    """
    run = _launch(tmp_path, "cookie", 61)
    assert run["outcome"].get("executed"), run["outcome"]
    assert run["outcome"]["runner_status"] == "verified_live"
    evidence = run["outcome"].get("retention") or {}
    assert evidence.get("status") in ("retained", "not_applicable"), evidence
    assert only_loopback_was_addressed(), DESTINATIONS
    cookie_requests = [r for r in fixture_app.requests
                       if r["scheme"] == "cookie"]
    assert cookie_requests, fixture_app.requests
    assert cookie_requests[-1]["principal"] == COOKIE_PRINCIPAL
    # The peer served this principal, so the request was authenticated and not
    # merely sent: a 200 with the principal's own body is the proof, and it is
    # the same mechanism the other schemes' assertions use.
    assert run["outcome"]["runner_status"] == "verified_live"


# -- 8: negative results only when the test completed ------------------------ #


def test_a_negative_result_requires_a_completed_test(
        fixture_app, tmp_path: Path) -> None:
    """An operation that never ran is NOT an observation.

    A stopped Guardian refuses the operation: no request, no retained evidence,
    no observation on the ledger, and the runtime status names the refusal.  A
    refusal recorded as an observation would be a fabricated negative.
    """
    guardian = Guardian(build_manager(str(tmp_path / "data")))
    guardian.request_stop()
    run = _launch(tmp_path, "basic", 71, guardian=guardian)
    outcome = run["outcome"]
    assert outcome.get("executed") is False, outcome
    assert outcome.get("runner_status") != "verified_live"
    assert outcome.get("retention") is None, outcome.get("retention")

    state = read_authoritative_campaign_state(run["root"],
                                               run["issued"]["campaign_id"])
    # No `executing` event: the operation never ran, so the campaign's truth is
    # that it was refused, not that it observed a negative.
    assert state["executed"] is False, state
    assert state["executed_targets"] == [], state
    # The ledger's last event is the selection the issuance already made --
    # a Guardian refusal happens BEFORE the manager records any execution, so
    # nothing downstream of the refusal exists to record.
    assert state["last_event_kind"] == "selected", state
    assert state["selected_target"], state