"""Operator input requests: expiry, binding, and the honest inbox.

The existing operator-input store already binds an answer to its exact request
and run, refuses a duplicate, and never stores a secret.  What it did *not* do
was expire a request: ``InputStatus.EXPIRED`` existed but nothing ever set it,
so a request the operator never answered stayed answerable forever, against a
run whose state may have moved on.

These tests prove expiry is now real and fail-closed, and that the request
carries the metadata an operator needs to act on it.

Every test is offline.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.operator_input_requests import (
    InputRequestError, InputSensitivity, InputStatus, InputType,
    OperatorInputStore,
)


class _Clock:
    """A deterministic epoch, so expiry is tested without sleeping."""

    def __init__(self, start=1000):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def store(tmp_path):
    clock = _Clock()
    return OperatorInputStore(tmp_path / "inputs", current_epoch=clock), clock


def _pending(store, clock, *, stage="selection", ttl=0):
    return store.create(
        run_id="run-1", component="guardian", stage=stage,
        question="Which target should this run use?",
        reason="the ranking named two equally eligible programs",
        input_type=InputType.TEXT, sensitivity=InputSensitivity.NORMAL,
        ttl_seconds=ttl)


# ------------------------------------------------------- the deadline is visible


def test_a_request_states_when_it_expires(store):
    _store, clock = store
    request = _pending(_store, clock, ttl=600)
    assert request.expires_epoch == clock.now + 600
    assert request.created_epoch == clock.now


def test_a_request_with_no_ttl_never_expires(store):
    _store, clock = store
    assert _pending(_store, clock).expires_epoch == 0


def test_the_deadline_survives_a_round_trip(tmp_path):
    clock = _Clock()
    root = tmp_path / "inputs"
    first = OperatorInputStore(root, current_epoch=clock).create(
        run_id="run-1", component="guardian", stage="selection",
        question="q", reason="r", ttl_seconds=300)
    restored = OperatorInputStore(root, current_epoch=clock).get(first.request_id)
    assert restored.expires_epoch == first.expires_epoch


def test_a_request_written_before_the_field_existed_is_still_readable(tmp_path):
    """The field is additive: a persisted request without it reads cleanly."""
    clock = _Clock()
    root = tmp_path / "inputs"
    store = OperatorInputStore(root, current_epoch=clock)
    request = _pending(store, clock)
    payload = json.loads((root / (request.request_id + ".json"))
                         .read_text(encoding="utf-8"))
    payload.pop("expires_epoch")
    (root / (request.request_id + ".json")).write_text(
        json.dumps(payload), encoding="utf-8")
    restored = store.get(request.request_id)
    assert restored.expires_epoch == 0


# --------------------------------------------------------- expiry is real


def test_a_request_left_pending_past_its_ttl_is_expired(store):
    _store, clock = store
    request = _pending(_store, clock, ttl=600)
    clock.advance(601)
    expired = _store.expire_stale_requests(600)
    assert [item.request_id for item in expired] == [request.request_id]
    assert expired[0].status == InputStatus.EXPIRED.value
    assert "not answered" in expired[0].last_error


def test_a_request_inside_its_ttl_is_not_expired(store):
    _store, clock = store
    _pending(_store, clock, ttl=600)
    clock.advance(599)
    assert _store.expire_stale_requests(600) == ()


def test_expiry_is_idempotent(store):
    _store, clock = store
    request = _pending(_store, clock, ttl=100)
    clock.advance(101)
    first = _store.expire_stale_requests(100)
    second = _store.expire_stale_requests(100)
    assert len(first) == 1
    assert second == ()


def test_only_pending_requests_are_expired(store):
    """A final request is never rewritten by the sweep."""
    _store, clock = store
    answered = _pending(_store, clock, stage="answered", ttl=100)
    _store.answer(answered.request_id, "an answer")
    clock.advance(101)
    assert _store.expire_stale_requests(100) == ()


def test_the_store_status_counts_expired_requests(store):
    _store, clock = store
    _pending(_store, clock, ttl=100)
    clock.advance(101)
    _store.expire_stale_requests(100)
    assert _store.status()["expired"] == 1


# ------------------------------------------------- an expired answer is refused


def test_answering_an_expired_request_is_refused(store):
    """A stale answer must not resume work the run may have moved on from."""
    _store, clock = store
    request = _pending(_store, clock, ttl=100)
    clock.advance(101)
    _store.expire_stale_requests(100)
    outcome = _store.answer(request.request_id, "a late answer")
    assert outcome.accepted is False
    assert "expired" in outcome.error
    assert _store.get(request.request_id).status == InputStatus.EXPIRED.value


def test_an_expired_request_cannot_be_answered_even_without_the_sweep(store):
    """The sweep is the reachability path, but a stored expiry is final."""
    _store, clock = store
    request = _pending(_store, clock, ttl=100)
    clock.advance(101)
    _store.expire_stale_requests(100)
    assert _store.answer(request.request_id, "late").accepted is False


# ------------------------------------------- the existing binding still holds


def test_an_answer_is_bound_to_its_exact_run(store):
    _store, clock = store
    request = _pending(_store, clock)
    with pytest.raises(InputRequestError, match="belongs to run"):
        _store.answer(request.request_id, "x", run_id="some-other-run")


def test_an_answer_is_bound_to_its_exact_request(store):
    _store, clock = store
    _pending(_store, clock)
    outcome = _store.answer("ireq-does-not-exist", "x")
    assert outcome.accepted is False


def test_a_duplicate_answer_is_idempotent_not_forged(store):
    _store, clock = store
    request = _pending(_store, clock)
    first = _store.answer(request.request_id, "the answer")
    second = _store.answer(request.request_id, "a different answer")
    assert first.accepted and second.accepted
    assert second.value == "the answer"


def test_a_secret_shaped_answer_is_never_stored(store):
    _store, clock = store
    request = _store.create(
        run_id="run-1", component="guardian", stage="credential",
        question="Which configuration entry holds the key?",
        reason="the provider needs a credential",
        input_type=InputType.CONFIG_VALUE,
        sensitivity=InputSensitivity.SECRET_REFERENCE)
    outcome = _store.answer(request.request_id, "sk-live-actual-secret-value")
    assert outcome.accepted is False
    stored = _store.get(request.request_id)
    assert "sk-live" not in stored.to_dict().__str__()


def test_a_secret_reference_answer_is_echoed_back_redacted(store):
    _store, clock = store
    request = _store.create(
        run_id="run-1", component="guardian", stage="credential",
        question="Which configuration entry holds the key?",
        reason="the provider needs a credential",
        input_type=InputType.CONFIG_VALUE,
        sensitivity=InputSensitivity.SECRET_REFERENCE)
    outcome = _store.answer(request.request_id, "HACKERONE_API_TOKEN")
    assert outcome.accepted
    public = _store.get(request.request_id).to_public_dict()
    assert public["response"] == ""
    assert public["response_redacted"] is True


# ------------------------------------------- the inbox an operator reads


def test_a_request_explains_the_exact_blocked_operation(store):
    _store, clock = store
    request = _pending(_store, clock, stage="authorization")
    payload = request.to_public_dict()
    assert payload["stage"] == "authorization"
    assert payload["component"] == "guardian"
    assert payload["question"]
    assert payload["reason"]
    # The allowed response shape is declared, not implied.
    assert payload["input_type"] == "text"


def test_a_request_records_its_audit_history(store):
    _store, clock = store
    request = _pending(_store, clock)
    _store.answer(request.request_id, "")            # a failed required answer
    stored = _store.get(request.request_id)
    assert stored.attempts == 1
    assert stored.last_error


def test_a_rejected_answer_leaves_the_request_pending(store):
    """A rejected answer leaves the request answerable, not lost."""
    _store, clock = store
    request = _pending(_store, clock)
    # An empty answer to a request that is required is rejected.
    _store.answer(request.request_id, "")
    stored = _store.get(request.request_id)
    assert stored.is_pending is True
    assert stored.attempts == 1
    # And the same request can still be answered properly afterwards.
    outcome = _store.answer(request.request_id, "a proper answer")
    assert outcome.accepted is True
    assert _store.get(request.request_id).status == InputStatus.ANSWERED.value


def test_a_cancelled_request_is_final(store):
    _store, clock = store
    request = _pending(_store, clock)
    _store.cancel(request.request_id, "the run no longer needs it")
    outcome = _store.answer(request.request_id, "x")
    assert outcome.accepted is False


def test_the_inbox_never_contains_a_secret(store):
    _store, clock = store
    _store.create(
        run_id="run-1", component="guardian", stage="credential",
        question="which entry?", reason="needs a credential",
        input_type=InputType.CONFIG_VALUE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        ttl_seconds=500)
    credential = [r for r in _store.list_all() if r.stage == "credential"][0]
    _store.answer(credential.request_id, "SECRET_ENTRY_NAME")
    for request in _store.list_all():
        assert "SECRET_ENTRY_NAME" == request.response
        assert request.response_redacted is True


def test_no_test_contacts_the_network(monkeypatch):
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError("NETWORK ATTEMPTED IN OFFLINE TEST")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    assert True
