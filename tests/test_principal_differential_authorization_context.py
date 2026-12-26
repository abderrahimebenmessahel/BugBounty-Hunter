"""The principal differential, driven by the PRODUCTION entry point.

``tests/test_differential_cycle_no_stubs.py`` proves the canonical Phase 31
chain (manager -> runner -> adapter -> retention) issues one request per
principal.  This file asks the harder question the operator's assessment raised:
does the path a CAMPAIGN actually uses -- ``prepare_campaign`` ->
``issue_operation`` -> ``execute_authorized_operation`` -- carry each principal's
identity to the runner, or does it issue two anonymous requests and call it a
differential?

Nothing here is stubbed.  The target is a real loopback HTTPS application with a
real authorization defect, the two principals are two real Basic credentials in
the credential reference store, and the requests are issued by the project's own
execution path against that server.

What this file establishes, in order:

1. BOTH operations execute -- two requests, one per principal, exactly the
   capability's own ``max_requests`` of 2;
2. each principal's identity REACHES THE RUNNER -- the application authenticates
   two distinct usernames, and the one-take lease that carried them is bound to
   the authorization that named them;
3. the differential's own contract is satisfied rather than silently
   abandoned: its ``fail_closed`` says "an anonymous observation establishes no
   principal scope", so an anonymous pair is not a partial success, it is the
   capability's own declared failure;
4. the observed authorization defect is DISTINGUISHED -- the two principals
   received different outcomes on the same target, which is what the capability
   establishes and what the discovery layer must then be able to compose into a
   candidate finding.
"""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_preparation import (  # noqa: E402
    AssetEvidence, ScopeEvidence, execute_authorized_operation,
    issue_operation, prepare_campaign)

from tests.fixtures.local_loopback_fixture import (  # noqa: E402
    DESTINATIONS, LOCAL_HOST, LocalLoopbackFixture, guarded_connect,
    only_loopback_was_addressed, write_local_certificate)

PROGRAM_ID = "127001"
CAPABILITY = "controlled_principal_differential_observation"
PRINCIPAL_A_USER = "principal-alpha"
PRINCIPAL_B_USER = "principal-beta"
CREDENTIAL_A = "credential-ref-fixture-alpha"
CREDENTIAL_B = "credential-ref-fixture-beta"
SECOND_PRINCIPAL = CREDENTIAL_B
TARGET = "https://127.0.0.1/"
#: Not a secret: synthetic fixture values, never a real credential.
SYNTHETIC_PASSWORD = "synthetic-fixture-password-not-a-secret"
#: The application's own belief about each account's owner.  Principal B's
#: record belongs to somebody else: the resource owner does not follow the
#: authenticated identity, which is the defect under test.
ACCOUNTS = {
    PRINCIPAL_A_USER: {"account": "acct-1001", "owner": PRINCIPAL_A_USER,
                       "balance": 120.00},
    PRINCIPAL_B_USER: {"account": "acct-4417", "owner": "principal-gamma",
                       "balance": 9912.55},
}


@pytest.fixture
def fixture_app(tmp_path: Path, monkeypatch):
    cert_path, key_path = write_local_certificate(tmp_path / "tls")
    DESTINATIONS.clear()
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert_path))
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    with LocalLoopbackFixture(cert_path, key_path, ACCOUNTS) as fixture:
        yield fixture


def _program() -> Dict[str, Any]:
    return {
        "program_id": PROGRAM_ID, "name": "Local Differential Fixture",
        "platform": "other", "url": "",
        "last_reviewed": "2026-11-14T00:00:00Z", "status": "active",
        "reward": {"currency": "USD", "min_reward": None,
                   "max_reward": None, "has_bounty": True},
        "restrictions": ["read only"],
        "scope": {"program_id": PROGRAM_ID,
                  "in_scope": [{"value": LOCAL_HOST, "asset_type": "url",
                                "description": "", "authoritative_value": ""}],
                  "out_of_scope": []},
    }


def _evidence() -> ScopeEvidence:
    return ScopeEvidence(
        program_id=PROGRAM_ID, handle="local-diff", team="Local",
        offers_bounties=True, retrieved_utc="2026-11-14T00:00:00+00:00",
        source="fixture: the local program authority",
        assets=(AssetEvidence(asset=LOCAL_HOST, asset_type="url",
                              eligible_for_bounty=True, instruction=""),))


def _write_credentials(store_dir: Path) -> None:
    """Two real Basic-auth credentials, one per principal."""
    store_dir.mkdir(parents=True, exist_ok=True)
    for reference, username in ((CREDENTIAL_A, PRINCIPAL_A_USER),
                                (CREDENTIAL_B, PRINCIPAL_B_USER)):
        record = {"credential_ref": reference,
                  "program_id": PROGRAM_ID,
                  "material": {"username": username,
                               "password": SYNTHETIC_PASSWORD},
                  "stored_at": "2026-11-14",
                  "note": "operator-supplied fixture credential"}
        (store_dir / ("%s.json" % reference)).write_text(
            json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")


def _prepared_root(tmp_path: Path, principal_reference: str, ordinal: int) -> Path:
    """One prepared root per principal: each operation carries its own authority.

    This is exactly what the scheduler does -- ``prepare`` binds the reference
    THIS action runs under, so a differential that prepared both sides under one
    reference would execute the same authority twice and establish nothing.
    """
    program = _program()
    program_path = tmp_path / "programs" / ("%s.json" % PROGRAM_ID)
    program_path.parent.mkdir(parents=True, exist_ok=True)
    program_path.write_text(json.dumps(program), encoding="utf-8")
    prepared = prepare_campaign(
        data_dir=tmp_path / "data", program=program,
        program_path=program_path, evidence=_evidence(),
        capability_id=CAPABILITY,
        target_inputs={"hostname": LOCAL_HOST, "target_path": "/",
                       "second_principal_reference": SECOND_PRINCIPAL},
        credential_reference=principal_reference,
        current_epoch=int(time.time()))
    assert not prepared.blocked, [s.reason for s in prepared.stages
                                  if s.status == "blocked"]
    root = Path(prepared.root)
    issued = issue_operation(
        root, approval_reference="approve-local-%d" % ordinal,
        authorization_reference="authorize-local-%d" % ordinal,
        credential_reference=principal_reference)
    assert issued.get("campaign_id"), issued
    return root


def _execute(root: Path, store_dir: Path, principal_reference: str):
    """Run one authorized operation through the real execution entry point."""
    return execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference=principal_reference,
        credential_store_dir=store_dir)


def _run_differential(fixture_app, tmp_path: Path) -> List[Dict[str, Any]]:
    store_dir = tmp_path / "secure" / "credentials"
    _write_credentials(store_dir)
    outcomes = []
    for ordinal, reference in enumerate((CREDENTIAL_A, CREDENTIAL_B), start=1):
        root = _prepared_root(tmp_path, reference, ordinal)
        outcomes.append(_execute(root, store_dir, reference))
    return outcomes


# -- 1. both requests execute ------------------------------------------------


def test_both_operations_execute_one_request_each(fixture_app,
                                                  tmp_path: Path):
    outcomes = _run_differential(fixture_app, tmp_path)
    assert all(outcome.get("executed") for outcome in outcomes), [
        outcome.get("stop_reason") for outcome in outcomes]
    assert [outcome.get("requests_made") for outcome in outcomes] == [1, 1], outcomes


# -- 2. each principal's identity reaches the runner ------------------------


def test_each_principals_identity_reaches_the_runner(fixture_app,
                                                     tmp_path: Path):
    """The differential's evidence contract names DISTINCT principals.

    The capability's own ``fail_closed`` says it plainly: "an anonymous
    observation establishes no principal scope".  So if the execution path cannot
    carry the credential it prepared, the honest result is that this capability
    cannot establish what it claims -- and this test says so, instead of letting
    two anonymous requests pass for a differential.
    """
    _run_differential(fixture_app, tmp_path)
    assert fixture_app.principals_seen() == [PRINCIPAL_A_USER,
                                            PRINCIPAL_B_USER], (
        "the production execution path issued no authenticated principal: %r "
        "seen for %d request(s)" % (fixture_app.principals_seen(),
                                    len(fixture_app.requests)))


def test_the_lease_is_bound_to_the_authorization_that_named_it(
        fixture_app, tmp_path: Path):
    """Each request carries ITS OWN principal, not a shared one.

    The one-take lease is checked against the authorization's credential
    reference, so a lease built for one principal cannot be claimed by the
    other's authorization.  Two requests with two distinct authenticated
    usernames is that binding observed on the wire.
    """
    _run_differential(fixture_app, tmp_path)
    authenticated = [r for r in fixture_app.requests if r["principal"]]
    assert len(authenticated) == 2, authenticated
    assert authenticated[0]["principal"] != authenticated[1]["principal"], \
        authenticated


# -- 3. the defect the differential exists for is observable -----------------


def test_the_two_principals_receive_distinguishable_outcomes(fixture_app,
                                                             tmp_path: Path):
    """A real authorization defect, distinguished by the real path.

    The application serves principal B a record that belongs to somebody else.
    Two authorized outcomes that differ is the semantic this capability
    establishes; it is only observable when both requests are authenticated.
    """
    _run_differential(fixture_app, tmp_path)
    assert fixture_app.bodies_for(PRINCIPAL_A_USER) == [
        json.dumps(ACCOUNTS[PRINCIPAL_A_USER], sort_keys=True)]
    assert fixture_app.bodies_for(PRINCIPAL_B_USER) == [
        json.dumps(ACCOUNTS[PRINCIPAL_B_USER], sort_keys=True)]
    # The defect signature: the record each principal received names an owner
    # who is NOT that principal, for the second one.
    assert ACCOUNTS[PRINCIPAL_A_USER]["owner"] == PRINCIPAL_A_USER
    assert ACCOUNTS[PRINCIPAL_B_USER]["owner"] != PRINCIPAL_B_USER


# -- 4. nothing left loopback ------------------------------------------------


def test_every_request_stayed_on_loopback(fixture_app, tmp_path: Path):
    _run_differential(fixture_app, tmp_path)
    assert DESTINATIONS, "no connection was attempted at all"
    assert only_loopback_was_addressed(), DESTINATIONS
    assert all(r["host"] in (LOCAL_HOST, None) for r in fixture_app.requests)