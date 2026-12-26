"""Operator-input deadlines, secret refusal, and durable grouping.

Three properties the live campaigns exposed as missing:

* a lapsed request is refused at the ANSWER, not only by a sweep nobody
  calls, and the operator can get a fresh request without colliding with the
  deterministic id of the expired one;
* an ordinary credential assignment (``password=hunter2``) is refused just
  like a prefixed token, and neither a question nor metadata persists a
  secret-shaped value;
* requests that ask the same thing are one durable group: one validated
  answer resumes every member, the group file never holds the answer, and a
  lost group index is rebuilt from the requests themselves.

Offline throughout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.operator_input_groups import (  # noqa: E402
    GroupStatus, InputGroupCorrelationError, OperatorInputGroupStore,
    group_id_for, validate_group_contract,
)
from agent.operator_input_requests import (  # noqa: E402
    InputSensitivity, InputStatus, InputType, OperatorInputStore,
)


class Clock:
    def __init__(self, epoch: int = 1_794_000_000) -> None:
        self.epoch = epoch

    def __call__(self) -> int:
        return self.epoch

    def advance(self, seconds: int) -> None:
        self.epoch += seconds


def _stores(tmp_path: Path, clock: Clock):
    store = OperatorInputStore(tmp_path / "input_requests", clock)
    groups = OperatorInputGroupStore(store, tmp_path / "input_groups", clock)
    return store, groups


# ---------------------------------------------------------------------------
# 1. Deadlines are enforced at the answer
# ---------------------------------------------------------------------------


def test_an_answer_after_the_deadline_is_refused_without_a_sweep(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(
        run_id="run-deadline", component="guardian", stage="approval",
        question="which approval reference?", reason="needed to resume",
        input_type=InputType.APPROVAL_REFERENCE, ttl_seconds=60)
    assert request.expires_epoch == clock.epoch + 60
    clock.advance(61)
    outcome = store.answer(request.request_id, "acceptance-2026-11-29-authz-x")
    assert outcome.accepted is False
    assert "expired" in outcome.error
    stored = store.get(request.request_id)
    assert stored is not None and stored.status == InputStatus.EXPIRED.value
    assert stored.response == ""
    # The lapsed request is not advertised as an answerable pending request.
    assert store.list_pending(request.run_id) == ()


def test_an_expired_request_can_be_reissued_without_id_collision(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    first = store.create(
        run_id="run-reissue", component="guardian", stage="recovery",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE, ttl_seconds=10)
    clock.advance(11)
    assert store.answer(first.request_id, "ref-principal-a").accepted is False
    assert store.get(first.request_id).status == InputStatus.EXPIRED.value
    second = store.create(
        run_id="run-reissue", component="guardian", stage="recovery",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE, ttl_seconds=10)
    assert second.request_id != first.request_id
    assert second.status == InputStatus.PENDING.value
    assert store.answer(second.request_id, "ref-principal-a").accepted is True
    # Both records remain; the lapsed one is the audit of the missed question.
    ids = {r.request_id for r in store.list_all()}
    assert {first.request_id, second.request_id} <= ids


def test_expire_due_requests_is_idempotent(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    store.create(run_id="run-sweep", component="a", stage="s",
                 question="value?", reason="needed", ttl_seconds=5)
    clock.advance(6)
    first = store.expire_due_requests()
    second = store.expire_due_requests()
    assert len(first) == 1 and second == ()


# ---------------------------------------------------------------------------
# 2. Credential assignments and question/metadata redaction
# ---------------------------------------------------------------------------


def test_a_credential_assignment_is_refused_and_never_persisted(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(
        run_id="run-secret", component="guardian", stage="config",
        question="the provider password", reason="needed")
    outcome = store.answer(request.request_id, "password=hunter2")
    assert outcome.accepted is False
    assert "credential" in outcome.error.lower()
    stored = store.get(request.request_id)
    assert stored.status == InputStatus.PENDING.value
    assert stored.response == ""
    for path in tmp_path.rglob("*.json"):
        assert "hunter2" not in path.read_text(encoding="utf-8")


def test_a_secret_reference_is_accepted_and_not_echoed(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(
        run_id="run-ref", component="guardian", stage="credential",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE)
    outcome = store.answer(request.request_id, "credential-ref-principal-a")
    assert outcome.accepted is True
    public = store.get(request.request_id).to_public_dict()
    assert public["response"] == ""
    assert public["response_redacted"] is True


def test_a_question_carrying_a_secret_is_redacted_before_storage(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(
        run_id="run-question", component="guardian", stage="failure",
        question="the call failed with token=sk-abcdef0123456789; what now?",
        reason="the error quoted the header",
        metadata={"failure": "Authorization: Bearer synthetic_fixture_abcdef0123456789xyz"})
    assert "sk-abcdef0123456789" not in request.question
    assert "abcdef0123456789xyz" not in request.reason
    assert "abcdef0123456789xyz" not in json.dumps(dict(request.metadata))
    stored = store.get(request.request_id)
    assert "sk-abcdef0123456789" not in stored.question


def test_a_short_assignment_in_a_question_is_masked_before_storage(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(
        run_id="run-short-question", component="guardian", stage="failure",
        question="the call failed with password=hunter2; what now?",
        reason="the provider said password=hunter2")
    assert "hunter2" not in request.question
    assert "hunter2" not in request.reason
    for path in tmp_path.rglob("*.json"):
        assert "hunter2" not in path.read_text(encoding="utf-8")


def test_a_credential_reference_request_is_always_secret_sensitivity(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(
        run_id="run-force-secret", component="guardian", stage="credential",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.NORMAL)
    assert request.sensitivity == InputSensitivity.SECRET_REFERENCE.value
    assert store.answer(request.request_id,
                        "credential-ref-principal-a").accepted is True
    assert store.get(request.request_id).to_public_dict()["response"] == ""


def test_an_explicit_id_from_another_run_is_refused(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    store.create(run_id="run-a", component="c", stage="s",
                 question="value?", reason="needed", request_id="shared-id")
    with pytest.raises(Exception):
        store.create(run_id="run-b", component="c", stage="s",
                     question="value?", reason="needed",
                     request_id="shared-id")


def test_a_marker_prefixed_assignment_is_still_refused(tmp_path):
    clock = Clock()
    store, _ = _stores(tmp_path, clock)
    request = store.create(run_id="run-marker", component="guardian",
                           stage="credential", question="value?",
                           reason="needed")
    outcome = store.answer(
        request.request_id,
        "⟨redacted:secret-shaped⟩ password=hunter2")
    assert outcome.accepted is False


# ---------------------------------------------------------------------------
# 3. Grouping: one question, one answer, every requester
# ---------------------------------------------------------------------------


def _credential_member(groups, index: int, run_id: str = "run-group"):
    return groups.request(
        run_id=run_id, component="component-%02d" % index,
        stage="stage-%02d" % index,
        question="which credential reference should this asset use?",
        reason="the campaign needs the operator's reference",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        campaign_id="camp-1", resume_stage="approval",
        metadata={"credential_reference": "ref-booking-a"})


def test_many_equivalent_requests_become_one_answerable_group(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    members = [_credential_member(groups, i)[1] for i in range(40)]
    listed = groups.list_groups()
    assert len(listed) == 1
    group = listed[0]
    assert group.member_count == 40
    assert group.is_secure_reference is True
    assert set(group.member_request_ids) == {m.request_id for m in members}
    assert groups.status()["consolidation_ratio"] == 40.0

    outcome = groups.answer(group.group_id, "credential-ref-booking-a")
    assert outcome.accepted is True
    assert outcome.answered_members == 39       # canonical + the other 39
    # One validation, every member answered, and a second answer is a no-op.
    assert groups.answer(group.group_id, "credential-ref-booking-a").accepted
    for member in members:
        assert groups.store.get(member.request_id).status == \
            InputStatus.ANSWERED.value
    plan = groups.resume_plan(group.group_id)
    assert plan["run_id"] == "run-group"
    assert plan["campaign_ids"] == ["camp-1"]
    assert plan["member_request_ids"] == list(group.member_request_ids)
    assert plan["answer_is_secret_reference"] is True


def test_different_questions_do_not_collapse(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    groups.request(run_id="run-distinct", component="a", stage="s1",
                   question="which asset?", reason="needed")
    groups.request(run_id="run-distinct", component="b", stage="s2",
                   question="which path?", reason="needed")
    assert len(groups.list_groups()) == 2


def test_a_bad_group_answer_is_refused_once_and_leaves_members_pending(
        tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    for i in range(3):
        _credential_member(groups, i)
    group = groups.list_groups()[0]
    outcome = groups.answer(group.group_id, "password=hunter2")
    assert outcome.accepted is False
    assert outcome.answered_members == 0
    for request_id in group.member_request_ids:
        assert groups.store.get(request_id).status == \
            InputStatus.PENDING.value
    # The refusal is recorded on the canonical request, not on every member.
    attempts = [groups.store.get(rid).attempts
                for rid in group.member_request_ids]
    assert attempts.count(1) == 1 and attempts.count(0) == 2


def test_group_files_never_hold_the_answer(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    for i in range(5):
        _credential_member(groups, i)
    group = groups.list_groups()[0]
    groups.answer(group.group_id, "credential-ref-booking-a")
    for path in groups.root.rglob("*.json"):
        text = path.read_text(encoding="utf-8")
        assert "credential-ref-booking-a" not in text
    assert groups.list_groups()[0].answer_digest


def test_a_group_expires_as_a_unit_and_refuses_a_late_answer(tmp_path):
    clock = Clock()
    store, groups = _stores(tmp_path, clock)
    first = groups.request(
        run_id="run-expiry", component="a", stage="s",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        metadata={"credential_reference": "ref-a"}, ttl_seconds=10)[1]
    clock.advance(11)
    expired = groups.expire_due()
    assert len(expired) == 1
    assert groups.list_groups()[0].status == GroupStatus.EXPIRED.value
    outcome = groups.answer(groups.list_groups()[0].group_id,
                            "credential-ref-a")
    assert outcome.accepted is False
    assert store.get(first.request_id).status == InputStatus.EXPIRED.value


def test_a_lost_group_index_is_rebuilt_from_the_requests(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    members = [_credential_member(groups, i) for i in range(3)]
    group = groups.list_groups()[0]
    for path in groups.root.glob("*.json"):
        path.unlink()
    recovered = groups.list_groups()
    assert len(recovered) == 1
    assert recovered[0].group_id == group.group_id
    assert recovered[0].member_count == 3
    assert set(recovered[0].member_request_ids) == \
        {request.request_id for _, request in members}


def test_a_group_with_any_member_deadline_expires_at_the_group_answer(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    groups.request(
        run_id="run-member-deadline", component="a", stage="s1",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        metadata={"credential_reference": "ref-a"}, ttl_seconds=0)
    groups.request(
        run_id="run-member-deadline", component="b", stage="s2",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        metadata={"credential_reference": "ref-a"}, ttl_seconds=5)
    group = groups.list_groups()[0]
    assert group.expires_epoch == clock.epoch + 5
    clock.advance(6)
    outcome = groups.answer(group.group_id, "credential-ref-a")
    assert outcome.accepted is False
    assert groups.list_groups()[0].status == GroupStatus.EXPIRED.value


def test_a_new_member_after_an_answer_gets_a_successor_group(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    first = _credential_member(groups, 0)[0]
    groups.answer(first.group_id, "credential-ref-a")
    successor, request = groups.request(
        run_id="run-group", component="late", stage="late",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        metadata={"credential_reference": "ref-booking-a"})
    assert successor.group_id != first.group_id
    assert successor.status == GroupStatus.PENDING.value
    assert request.status == InputStatus.PENDING.value
    assert len(groups.list_groups()) == 2


def test_a_cancelled_member_makes_the_group_partial_not_answered(tmp_path):
    clock = Clock()
    store, groups = _stores(tmp_path, clock)
    group, canonical = _credential_member(groups, 0)
    _, second = _credential_member(groups, 1)
    store.cancel(second.request_id, "the asset was removed from the plan")
    outcome = groups.answer(group.group_id, "credential-ref-booking-a")
    assert outcome.accepted is False
    assert outcome.answered_members == 0      # the cancelled member did not take it
    assert groups.list_groups()[0].status == GroupStatus.PARTIAL.value
    # Re-answering is safe and still partial; it never claims full success.
    assert groups.answer(group.group_id, "credential-ref-booking-a").accepted is False


def test_the_canonical_response_is_what_fans_out(tmp_path):
    clock = Clock()
    store, groups = _stores(tmp_path, clock)
    group, canonical = _credential_member(groups, 0)
    _, second = _credential_member(groups, 1)
    assert store.answer(canonical.request_id,
                        "credential-ref-first").accepted is True
    groups.answer(group.group_id, "credential-ref-second")
    assert store.get(second.request_id).response == "credential-ref-first"


def test_successors_are_walked_until_a_non_final_generation(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    first, _ = _credential_member(groups, 0)
    groups.answer(first.group_id, "credential-ref-a")
    second, _ = groups.request(
        run_id="run-group", component="late-1", stage="late-1",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        metadata={"credential_reference": "ref-booking-a"})
    groups.answer(second.group_id, "credential-ref-a")
    third, request = groups.request(
        run_id="run-group", component="late-2", stage="late-2",
        question="which credential reference?", reason="needed",
        input_type=InputType.CREDENTIAL_REFERENCE,
        sensitivity=InputSensitivity.SECRET_REFERENCE,
        metadata={"credential_reference": "ref-booking-a"})
    assert third.group_id not in (first.group_id, second.group_id)
    assert third.status == GroupStatus.PENDING.value
    assert request.status == InputStatus.PENDING.value


def test_conflicting_member_answers_make_the_group_partial(tmp_path):
    clock = Clock()
    store, groups = _stores(tmp_path, clock)
    group, _ = _credential_member(groups, 0)
    _, second = _credential_member(groups, 1)
    assert store.answer(second.request_id,
                        "credential-ref-other").accepted is True
    outcome = groups.answer(group.group_id, "credential-ref-booking-a")
    assert outcome.accepted is False
    assert groups.list_groups()[0].status == GroupStatus.PARTIAL.value


def test_group_answers_bind_to_their_run(tmp_path):
    clock = Clock()
    _, groups = _stores(tmp_path, clock)
    group = _credential_member(groups, 0)[0]
    with pytest.raises(InputGroupCorrelationError):
        groups.answer(group.group_id, "credential-ref-a", run_id="run-other")


def test_the_group_contract_self_check_holds():
    assert validate_group_contract() == ()
    assert group_id_for("run", "key").startswith("igroup-")
