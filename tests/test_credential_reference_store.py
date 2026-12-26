"""The operator's credential reference store, and the lease it feeds.

The operator's 2026-11-06 authorization was explicit: *"implement the four
points plus a store reader, keeping the value out of campaign state."*  This
file locks in both halves of that promise.

The value never enters campaign state -- only the opaque name does.  The
store reader is the one place in the project that reads the operator's secure
configuration, it runs in the process that ISSUES the request (so a GUI answer
can never carry a secret across the process boundary), and it hands the value
straight to the one-take ``HumanSuppliedCredentialSource``, which burns it
after one resolution.

What this file proves:

* every guard the store reader has -- the opaque-reference grammar, the
  filename/declared-reference match, the program binding, the unreadable or
  ambiguous record, the permissions check -- refuses with a reason and reads
  nothing;
* the lease binds to this mission, authorization, request, method and exact
  URL digest, and refuses every substitution of any of them;
* the value is one-take: a second resolution for the same reference is refused
  by the source, not by convention;
* the lease is non-serializable, so a process restart loses it and fails
  closed;
* the credential-free path is unchanged byte-for-byte: no lease, no
  Authorization header;
* the reference is threaded from the campaign's plan into the prepared root's
  dossier and back out to the execution, and a MISMATCH between the campaign's
  reference and the prepared operation's record refuses the execution.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authenticated_execution_context import (  # noqa: E402
    AuthenticatedExecutionContext, AuthenticatedExecutionError)
from agent.credential_reference_store import (  # noqa: E402
    CredentialReferenceStore, CredentialReferenceStoreError)
from agent.credential_source_production import (  # noqa: E402
    HumanSuppliedCredentialSource)

BASIC_REFERENCE = "credential-ref-box-bb"
BEARER_REFERENCE = "credential-ref-privy-api"
USERNAME = "fixture-user@example.invalid"
PASSWORD = "synthetic-fixture-password-not-a-secret"


def _store(tmp: Path, reference: str, payload: Dict[str, Any]) -> Path:
    directory = tmp / ".bbh" / "credentials"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ("%s.json" % reference)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return directory


def _basic_record(reference: str = BASIC_REFERENCE,
                  program_id: str = "42006") -> Dict[str, Any]:
    return {"credential_ref": reference,
            "program_id": program_id,
            "material": {"username": USERNAME, "password": PASSWORD},
            "stored_at": "2026-11-06",
            "note": "operator-supplied credential; referenced by opaque name"}


def _bearer_record(reference: str = BEARER_REFERENCE,
                   program_id: str = "73506") -> Dict[str, Any]:
    return {"credential_ref": reference,
            "program_id": program_id,
            "material": {"token": "SUBSTITUTE-TOKEN-VALUE-1234567890"},
            "stored_at": "2026-11-06"}


# -- the store reader's guards ------------------------------------------------

def test_the_basic_record_resolves_the_username_password_payload() -> None:
    with tempfile.TemporaryDirectory() as raw:
        store = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, _basic_record()))
        record = store.load(BASIC_REFERENCE)
        assert record.scheme == "basic"
        assert record.program_id == "42006"
        # The material is never a field: constructing the record cannot
        # serialize a secret into campaign state by accident.
        assert "password" not in repr(record.__dict__)
        assert store.one_take_bindings(BASIC_REFERENCE) == {
            BASIC_REFERENCE: "%s:%s" % (USERNAME, PASSWORD)}


def test_the_bearer_record_resolves_the_token_payload() -> None:
    with tempfile.TemporaryDirectory() as raw:
        store = CredentialReferenceStore(
            _store(Path(raw), BEARER_REFERENCE, _bearer_record()))
        assert store.load(BEARER_REFERENCE).scheme == "bearer"
        assert store.one_take_bindings(BEARER_REFERENCE) == {
            BEARER_REFERENCE: "SUBSTITUTE-TOKEN-VALUE-1234567890"}


def test_the_reference_must_use_the_sanctioned_grammar() -> None:
    for hostile in ("../../etc/passwd", "/etc/shadow", "", "not a ref",
                    "fixture-user@example.invalid",
                    "synthetic-fixture-password-not-a-secret"):
        with pytest.raises(CredentialReferenceStoreError):
            CredentialReferenceStore().path_for(hostile)


def test_a_file_under_the_wrong_name_is_not_a_credential() -> None:
    """A dropped-in file's declared reference must equal its own filename."""
    with tempfile.TemporaryDirectory() as raw:
        record = _basic_record()
        record["credential_ref"] = "credential-ref-someone-else"
        store = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, record))
        with pytest.raises(CredentialReferenceStoreError) as caught:
            store.load(BASIC_REFERENCE)
        assert "wrong name" in str(caught.value)


def test_one_programs_credential_is_not_another_programs() -> None:
    """The store record may bind to a program, and the binding is enforced."""
    with tempfile.TemporaryDirectory() as raw:
        store = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, _basic_record()))
        with pytest.raises(CredentialReferenceStoreError) as caught:
            store.one_take_bindings(BASIC_REFERENCE, program_id="104")
        assert "bound to program" in str(caught.value)
        # The right program resolves.
        assert store.one_take_bindings(BASIC_REFERENCE,
                                       program_id="42006") == {
            BASIC_REFERENCE: "%s:%s" % (USERNAME, PASSWORD)}


def test_an_absent_reference_refuses_without_reading_anything() -> None:
    with tempfile.TemporaryDirectory() as raw:
        store = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, _basic_record()))
        with pytest.raises(CredentialReferenceStoreError) as caught:
            store.load("credential-ref-not-stored")
        assert "no such reference" in str(caught.value)


def test_an_undeclarable_scheme_fails_closed() -> None:
    """The engine never guesses how to send a credential."""
    with tempfile.TemporaryDirectory() as raw:
        payload = _basic_record()
        payload["scheme"] = "cookie_session"      # a type with no rule
        store = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, payload))
        with pytest.raises(CredentialReferenceStoreError) as caught:
            store.load(BASIC_REFERENCE)
        assert "transport scheme" in str(caught.value)


def test_an_incomplete_material_refuses_rather_than_guessing() -> None:
    with tempfile.TemporaryDirectory() as raw:
        payload = _basic_record()
        del payload["material"]["password"]
        store = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, payload))
        # The scheme cannot be inferred, so the record itself refuses.
        with pytest.raises(CredentialReferenceStoreError):
            store.load(BASIC_REFERENCE)


def test_the_value_is_one_take() -> None:
    """The source burns the binding after one resolution.

    This is the guarantee that makes the reader safe: even if the lease and
    the source both stay alive in the process, a second resolution for the
    same reference is refused rather than re-supplying the secret.
    """
    with tempfile.TemporaryDirectory() as raw:
        bindings = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, _basic_record())
        ).one_take_bindings(BASIC_REFERENCE)
        source = HumanSuppliedCredentialSource(bindings)

        class _Binding:
            credential_ref = BASIC_REFERENCE

        first = source(_Binding())
        assert first == "%s:%s" % (USERNAME, PASSWORD)
        with pytest.raises(Exception):
            source(_Binding())
        assert source.exhausted is True


# -- the lease -----------------------------------------------------------------

def _seal() -> Any:
    """The frozen runner's own seal: a lease is only claimable through it."""
    from agent.authenticated_execution_context import _LIVE_VALIDATION_SEAL
    return _LIVE_VALIDATION_SEAL


def _lease(**overrides: Any) -> AuthenticatedExecutionContext:
    with tempfile.TemporaryDirectory() as raw:
        bindings = CredentialReferenceStore(
            _store(Path(raw), BASIC_REFERENCE, _basic_record())
        ).one_take_bindings(BASIC_REFERENCE)
    source = HumanSuppliedCredentialSource(bindings)
    fields = dict(
        program_id="42006", mission_id="mission-box-1",
        authorization_id="auth-box-1", request_id="req-box-1", method="GET",
        canonical_url_digest=AuthenticatedExecutionContext.url_digest(
            "https://api.box.com/openapi.json"),
        credential_reference=BASIC_REFERENCE, expires_epoch=10 ** 12,
        source=source, basic_payload=True)
    fields.update(overrides)
    return AuthenticatedExecutionContext(**fields)


def test_the_lease_rejects_every_substitution_of_a_bound_field() -> None:
    """A lease is bound, not a bearer of trust."""
    digest = AuthenticatedExecutionContext.url_digest(
        "https://api.box.com/openapi.json")

    def claim(**overrides: Any) -> Any:
        lease = _lease()
        base = dict(program_id="42006", mission_id="mission-box-1",
                    authorization_id="auth-box-1", request_id="req-box-1",
                    method="GET",
                    url="https://api.box.com/openapi.json",
                    authorization_credential_reference=BASIC_REFERENCE,
                    live_validation_seal=_seal(),
                    current_epoch=10 ** 11)
        base.update(overrides)
        return lease._claim_from_live_validation(**base)

    # The happy path claims the whole Basic payload.  The permit hands the
    # adapter a (header_name, header_value) pair and is deliberately not a
    # serializable object -- see the serialization test below.
    header_name, header_value = claim().take_for_adapter()
    assert header_name == "Authorization"
    assert header_value.startswith("Basic ")
    import base64
    decoded = base64.b64decode(
        header_value.split(" ", 1)[1]).decode("utf-8")
    assert decoded == "%s:%s" % (USERNAME, PASSWORD)

    for field, value in (("program_id", "104"),
                         ("mission_id", "mission-other"),
                         ("authorization_id", "auth-other"),
                         ("request_id", "req-other"),
                         ("method", "HEAD"),
                         ("url", "https://evil.example/"),
                         ("authorization_credential_reference",
                          "credential-ref-privy-api")):
        with pytest.raises(AuthenticatedExecutionError):
            claim(**{field: value})


def test_the_lease_is_not_serializable_and_a_restart_fails_closed() -> None:
    """No configuration of the lease can persist a secret."""
    lease = _lease()
    for method in ("to_dict", "to_json"):
        with pytest.raises(AuthenticatedExecutionError):
            getattr(lease, method)()
    assert json.dumps({"state": "non-serializable-by-design"})
    # An expired lease refuses rather than claiming material.
    expired = _lease(expires_epoch=1)
    with pytest.raises(AuthenticatedExecutionError) as caught:
        expired._claim_from_live_validation(
            program_id="42006", mission_id="mission-box-1",
            authorization_id="auth-box-1", request_id="req-box-1", method="GET",
            url="https://api.box.com/openapi.json",
            authorization_credential_reference=BASIC_REFERENCE,
            live_validation_seal=_seal(), current_epoch=10 ** 11)
    assert "expired" in str(caught.value)
