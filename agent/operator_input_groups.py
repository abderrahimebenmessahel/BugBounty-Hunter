"""Durable groups of equivalent operator input requests.

The input store is deliberately one-request-per-file: correlation is exact,
and a wrong answer to one run can never resume another.  That safety property
has a cost the live campaigns made visible -- the Booking sprint produced 197
pending input requests, many of them the *same* credential or configuration
question asked by different components, assets or stages.  Answering them one
by one is error-prone and makes the operator's inbox a duplicate list, while
answering the wrong one leaves the rest pending forever.

This module adds the missing consolidation layer without changing the store's
correlation rules:

* a **group** is the set of requests in one run that ask for the same thing,
  identified by a stable key (an explicit ``metadata["group_key"]``, a
  credential/config name, an approval fingerprint, or a normalized question);
* every member remains its own durable request with its own id, so exact
  correlation, expiry and audit are unchanged;
* answering the group answers the canonical request first and then fans the
  same validated answer out to every other member -- one decision, one
  validation, every requester resumed;
* the group file never holds the answer.  It records only a digest and
  whether the answer was a secret reference, so an inbox artifact cannot leak
  a credential;
* a lapsed group is expired as a unit, and a fresh request gets a fresh
  group generation rather than silently reviving the stale one;
* if a group file is missing or corrupt, the groups are rebuilt from the
  requests' own ``metadata["group_id"]``/``group_key`` records.  The requests
  are authoritative; the group index is a projection.

WHAT THIS MODULE NEVER DOES.

It does not create an authorization, widen a scope, accept a secret value,
or answer anything the store's own validation would refuse.  It is a fan-out
of the store's existing, exact answer operation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from agent.operator_input_requests import (
    AnswerOutcome, InputRequest, InputRequestError, InputSensitivity,
    InputStatus, InputType, OperatorInputStore, category_of,
)

GROUP_SCHEMA_VERSION = "bbh-operator-input-group-v1"

#: Group keys are bounded and opaque: they are an index, never evidence.
_MAX_KEY = 160


class GroupStatus(str, Enum):
    """The lifecycle of one consolidated request."""

    PENDING = "pending"
    ANSWERED = "answered"
    #: The canonical answer was accepted but at least one member could not be
    #: answered (expired or cancelled).  The group is re-answerable to finish
    #: the remaining members; it is never reported as fully answered.
    PARTIAL = "partial"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class InputGroupError(ValueError):
    """A group could not be read, written or answered as asked."""


class InputGroupCorrupt(InputGroupError):
    """The durable group index is unreadable; the requests can rebuild it."""


class InputGroupCorrelationError(InputGroupError):
    """The group and the run do not belong together."""


@dataclass(frozen=True)
class InputGroup:
    """One durable group of equivalent requests."""

    group_id: str
    run_id: str
    key: str
    category: str
    input_type: str
    sensitivity: str
    question: str
    reason: str
    canonical_request_id: str
    member_request_ids: Tuple[str, ...]
    status: str
    created_epoch: int
    updated_epoch: int
    expires_epoch: int
    answered_epoch: int = 0
    answer_digest: str = ""
    response_redacted: bool = False
    campaign_id: str = ""
    resume_stages: Tuple[str, ...] = ()

    @property
    def is_pending(self) -> bool:
        return self.status == GroupStatus.PENDING.value

    @property
    def is_secure_reference(self) -> bool:
        return self.sensitivity == InputSensitivity.SECRET_REFERENCE.value

    @property
    def member_count(self) -> int:
        return len(self.member_request_ids)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": GROUP_SCHEMA_VERSION,
            "group_id": self.group_id,
            "run_id": self.run_id,
            "key": self.key,
            "category": self.category,
            "input_type": self.input_type,
            "sensitivity": self.sensitivity,
            "question": self.question,
            "reason": self.reason,
            "canonical_request_id": self.canonical_request_id,
            "member_request_ids": list(self.member_request_ids),
            "status": self.status,
            "created_epoch": self.created_epoch,
            "updated_epoch": self.updated_epoch,
            "expires_epoch": self.expires_epoch,
            "answered_epoch": self.answered_epoch,
            "answer_digest": self.answer_digest,
            "response_redacted": self.response_redacted,
            "campaign_id": self.campaign_id,
            "resume_stages": list(self.resume_stages),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "InputGroup":
        if str(payload.get("schema_version", "")) != GROUP_SCHEMA_VERSION:
            raise InputGroupCorrupt("input group schema mismatch")
        try:
            return cls(
                group_id=str(payload["group_id"]),
                run_id=str(payload["run_id"]),
                key=str(payload["key"]),
                category=str(payload.get("category", "configuration")),
                input_type=str(payload.get("input_type", InputType.TEXT.value)),
                sensitivity=str(payload.get("sensitivity",
                                            InputSensitivity.NORMAL.value)),
                question=str(payload.get("question", "")),
                reason=str(payload.get("reason", "")),
                canonical_request_id=str(payload["canonical_request_id"]),
                member_request_ids=tuple(
                    str(r) for r in payload.get("member_request_ids", ())),
                status=str(payload.get("status",
                                       GroupStatus.PENDING.value)),
                created_epoch=int(payload.get("created_epoch", 0)),
                updated_epoch=int(payload.get("updated_epoch", 0)),
                expires_epoch=int(payload.get("expires_epoch", 0) or 0),
                answered_epoch=int(payload.get("answered_epoch", 0) or 0),
                answer_digest=str(payload.get("answer_digest", "")),
                response_redacted=bool(payload.get("response_redacted", False)),
                campaign_id=str(payload.get("campaign_id", "")),
                resume_stages=tuple(
                    str(s) for s in payload.get("resume_stages", ())),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise InputGroupCorrupt("malformed input group: " + str(exc)) from exc

    def public_dict(self, requests: Iterable[InputRequest] = ()) -> Dict[str, Any]:
        """The operator-facing view: never includes an answer value."""
        payload = self.to_dict()
        payload["answer_digest"] = "present" if self.answer_digest else ""
        payload["members"] = [r.to_public_dict() for r in requests]
        return payload


@dataclass(frozen=True)
class GroupAnswerOutcome:
    """The result of answering one group."""

    accepted: bool
    group_id: str
    run_id: str
    canonical: Optional[AnswerOutcome] = None
    member_outcomes: Tuple[AnswerOutcome, ...] = ()
    error: str = ""
    group: Optional[InputGroup] = None

    @property
    def answered_members(self) -> int:
        return sum(1 for outcome in self.member_outcomes if outcome.accepted)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "group_id": self.group_id,
            "run_id": self.run_id,
            "error": self.error,
            "answered_members": self.answered_members,
            "canonical": self.canonical.to_dict() if self.canonical else None,
            "members": [outcome.to_dict() for outcome in self.member_outcomes],
            "group": self.group.public_dict() if self.group else None,
        }


def _bounded(text: str) -> str:
    value = re.sub(r"\s+", " ", str(text or "")).strip()
    return value if len(value) <= _MAX_KEY else value[:_MAX_KEY]


def group_key_for(*, input_type: str, question: str,
                  metadata: Optional[Mapping[str, Any]] = None,
                  category: str = "") -> str:
    """A stable, non-secret key for one logical question.

    An explicit ``group_key`` wins: a component that knows what the answer
    satisfies can say so.  Otherwise the key names the *thing asked for*
    (the credential or configuration entry, the approval fingerprint) before
    falling back to the normalized question.  The key never includes a
    response value.
    """
    meta = dict(metadata or {})
    explicit = str(meta.get("group_key", "") or "").strip()
    if explicit:
        return _bounded(explicit)
    for field_name, prefix in (
            ("credential_reference", "credential"),
            ("credential_name", "credential"),
            ("credential_ref", "credential"),
            ("config_key", "config"),
            ("config_path", "config"),
            ("configuration_key", "config"),
            ("approval_fingerprint", "approval"),
            ("fingerprint", "approval"),
            ("target_path", "path")):
        value = meta.get(field_name)
        if value:
            return _bounded("%s:%s" % (prefix, value))
    category = category or category_of(input_type)
    return _bounded("%s:%s:%s" % (
        category, str(input_type or "text"), re.sub(r"\s+", " ",
                                                    str(question or "")).strip().lower()))


def group_id_for(run_id: str, key: str) -> str:
    """The deterministic id of one run's group for one key."""
    material = "%s|%s|%s" % (GROUP_SCHEMA_VERSION, run_id, key)
    return "igroup-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class OperatorInputGroupStore:
    """Durable grouping over an existing :class:`OperatorInputStore`."""

    def __init__(self, store: OperatorInputStore,
                 groups_root: Optional[str | Path] = None,
                 current_epoch: Optional[Any] = None) -> None:
        self._store = store
        self._root = Path(groups_root) if groups_root is not None \
            else Path(store.root).parent / "input_groups"
        self._lock = threading.RLock()
        self._now = current_epoch or getattr(store, "_now", None) \
            or (lambda: int(__import__("time").time()))

    @property
    def root(self) -> Path:
        return self._root

    @property
    def store(self) -> OperatorInputStore:
        return self._store

    # -- storage ----------------------------------------------------------

    def _path_for(self, group_id: str) -> Path:
        safe = "".join(ch for ch in str(group_id)
                       if ch.isalnum() or ch in "-_") or "group"
        return self._root / ("%s.json" % safe)

    def _write(self, group: InputGroup) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(group.to_dict(), sort_keys=True,
                             ensure_ascii=False).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(self._root),
                                            prefix=".group-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self._path_for(group.group_id))
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _read(self, group_id: str) -> Optional[InputGroup]:
        path = self._path_for(group_id)
        if not path.is_file():
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return InputGroup.from_dict(json.load(handle))
        except (OSError, json.JSONDecodeError) as exc:
            raise InputGroupCorrupt(
                "input group %s is unreadable: %s" % (group_id, exc)) from exc

    # -- creation and joining ---------------------------------------------

    def request(self, *, run_id: str, component: str, stage: str,
                question: str, reason: str,
                input_type: InputType = InputType.TEXT,
                sensitivity: InputSensitivity = InputSensitivity.NORMAL,
                required: bool = True, campaign_id: str = "",
                resume_stage: str = "", metadata: Optional[Mapping[str, Any]] = None,
                request_id: str = "", ttl_seconds: int = 0) -> Tuple[InputGroup, InputRequest]:
        """Create (or join) the durable group for one logical question.

        A member request is still created in the store -- exact correlation
        is unchanged.  The request's metadata records its group id and key so
        the index can be rebuilt from the requests alone.
        """
        if not run_id:
            raise InputGroupError("an input group must name its run")
        meta = dict(metadata or {})
        key = group_key_for(input_type=input_type.value, question=question,
                            metadata=meta)
        category = category_of(input_type.value)
        group_id = group_id_for(run_id, key)
        with self._lock:
            now = int(self._now())
            group = self._read(group_id)
            # A lapsed, answered or cancelled group is final: a new member
            # starts a successor group rather than joining a decision that
            # has already been made (or missed).  A successor can itself be
            # final; walk generations until a non-final one (or refuse).
            attempts = 0
            final_statuses = (GroupStatus.EXPIRED.value,
                              GroupStatus.ANSWERED.value,
                              GroupStatus.CANCELLED.value,
                              GroupStatus.PARTIAL.value)
            while group is not None and group.status in final_statuses:
                attempts += 1
                if attempts > 8:
                    raise InputGroupError(
                        "input group %s has too many final successor "
                        "generations; refusing to create another" % group_id)
                group_id = self._successor_id(group_id, now, attempts)
                group = self._read(group_id)
            meta = {**meta, "group_id": group_id, "group_key": key}
            request = self._store.create(
                run_id=run_id, component=component, stage=stage,
                question=question, reason=reason, input_type=input_type,
                sensitivity=sensitivity, required=required,
                campaign_id=campaign_id, resume_stage=resume_stage,
                metadata=meta, request_id=request_id,
                ttl_seconds=ttl_seconds)
            if group is None:
                group = InputGroup(
                    group_id=group_id, run_id=run_id, key=key,
                    category=category, input_type=request.input_type,
                    sensitivity=request.sensitivity,
                    question=request.question, reason=request.reason,
                    canonical_request_id=request.request_id,
                    member_request_ids=(request.request_id,),
                    status=GroupStatus.PENDING.value,
                    created_epoch=now, updated_epoch=now,
                    expires_epoch=int(request.expires_epoch or 0),
                    campaign_id=campaign_id or request.campaign_id,
                    resume_stages=(resume_stage or stage,))
            else:
                members = group.member_request_ids
                if request.request_id not in members:
                    members = members + (request.request_id,)
                stages = group.resume_stages
                stage_value = resume_stage or stage
                if stage_value and stage_value not in stages:
                    stages = stages + (stage_value,)
                group = replace(
                    group, member_request_ids=members,
                    updated_epoch=now,
                    expires_epoch=(min(
                        [int(e) for e in (group.expires_epoch,
                                          request.expires_epoch) if e])
                        if (group.expires_epoch or request.expires_epoch) else 0),
                    campaign_id=group.campaign_id or campaign_id,
                    resume_stages=stages)
            self._write(group)
            return group, request

    def _successor_id(self, base_id: str, now: int,
                      counter: int = 0) -> str:
        material = "%s|%d|%d" % (base_id, now, int(counter))
        return base_id + "-r" + hashlib.sha256(
            material.encode("utf-8")).hexdigest()[:8]

    # -- answering ---------------------------------------------------------

    def answer(self, group_id: str, value: str, *, run_id: str = ""
               ) -> GroupAnswerOutcome:
        """Answer the group once and fan the answer out to every member."""
        with self._lock:
            group = self._read(group_id)
            if group is None:
                return GroupAnswerOutcome(
                    False, group_id, run_id,
                    error="no input group with id %s" % group_id)
            if run_id and group.run_id != run_id:
                raise InputGroupCorrelationError(
                    "input group %s belongs to run %s, not %s"
                    % (group_id, group.run_id, run_id))
            now = int(self._now())
            if group.status in (GroupStatus.PENDING.value,
                               GroupStatus.PARTIAL.value) and \
                    group.expires_epoch and now >= int(group.expires_epoch):
                lapsed = replace(
                    group, status=GroupStatus.EXPIRED.value,
                    updated_epoch=now, answer_digest="")
                self._write(lapsed)
                return GroupAnswerOutcome(
                    False, group_id, group.run_id,
                    error=("input group %s expired; issue a fresh request "
                           "rather than answering the stale one" % group_id),
                    group=lapsed)
            if group.status == GroupStatus.ANSWERED.value:
                return GroupAnswerOutcome(
                    True, group_id, group.run_id, error="", group=group)
            if group.status == GroupStatus.EXPIRED.value:
                return GroupAnswerOutcome(
                    False, group_id, group.run_id,
                    error=("input group %s expired; issue a fresh request "
                           "rather than answering the stale one" % group_id),
                    group=group)
            if group.status not in (GroupStatus.PENDING.value,
                                    GroupStatus.PARTIAL.value):
                return GroupAnswerOutcome(
                    False, group_id, group.run_id,
                    error="input group %s is %s" % (group_id, group.status),
                    group=group)
            # The canonical request is the group's own validation gate.  A
            # refusal leaves every member pending and records the attempt on
            # the canonical request only.
            canonical = self._store.answer(
                group.canonical_request_id, value, run_id=group.run_id)
            if not canonical.accepted:
                refreshed = self._read(group_id) or group
                if canonical.request is not None and \
                        canonical.request.status == InputStatus.EXPIRED.value:
                    refreshed = replace(
                        refreshed, status=GroupStatus.EXPIRED.value,
                        updated_epoch=int(self._now()),
                        answer_digest="")
                    self._write(refreshed)
                return GroupAnswerOutcome(
                    False, group_id, group.run_id, canonical=canonical,
                    error=canonical.error, group=refreshed)
            # The canonical response is authoritative: a pending group whose
            # canonical was answered directly must fan out that value, not a
            # new value supplied by this call.
            fanout_value = canonical.value
            outcomes: List[AnswerOutcome] = []
            for member_id in group.member_request_ids:
                if member_id == group.canonical_request_id:
                    continue
                try:
                    outcome = self._store.answer(member_id, fanout_value,
                                                 run_id=group.run_id)
                except InputRequestError as exc:
                    outcome = AnswerOutcome(
                        False, member_id, group.run_id, error=str(exc))
                if outcome.accepted and str(outcome.value or "") != \
                        str(fanout_value or ""):
                    # The store returns the existing response for an
                    # already-answered member.  If it disagrees with the
                    # canonical value, the group is not fully answered: the
                    # members hold different answers.
                    outcome = AnswerOutcome(
                        False, member_id, group.run_id,
                        error=("the member was already answered with a "
                               "different value"),
                        request=outcome.request)
                outcomes.append(outcome)
            fully_answered = all(outcome.accepted for outcome in outcomes)
            answered = replace(
                group,
                status=(GroupStatus.ANSWERED.value if fully_answered
                        else GroupStatus.PARTIAL.value),
                answer_digest=hashlib.sha256(
                    str(fanout_value or "").encode("utf-8")).hexdigest(),
                response_redacted=canonical.request.response_redacted
                if canonical.request else group.is_secure_reference,
                answered_epoch=int(self._now()),
                updated_epoch=int(self._now()))
            self._write(answered)
            return GroupAnswerOutcome(
                fully_answered, group_id, group.run_id, canonical=canonical,
                member_outcomes=tuple(outcomes), group=answered,
                error="" if fully_answered else
                "the canonical answer was accepted but %d member(s) could "
                "not be answered" % (len(outcomes) - sum(
                    1 for outcome in outcomes if outcome.accepted)))

    # -- expiry and resume ------------------------------------------------

    def expire_due(self) -> Tuple[InputGroup, ...]:
        """Expire every group whose own deadline has passed, as a unit."""
        expired_requests = self._store.expire_due_requests()
        expired_ids = {self._request_group_id(r) for r in expired_requests
                       if self._request_group_id(r)}
        changed: List[InputGroup] = []
        with self._lock:
            for group in self.list_groups():
                if not group.is_pending:
                    continue
                now = int(self._now())
                past = (group.expires_epoch and now >= int(group.expires_epoch))
                if not past and group.group_id not in expired_ids:
                    continue
                lapsed = replace(
                    group, status=GroupStatus.EXPIRED.value,
                    updated_epoch=now,
                    answer_digest="")
                self._write(lapsed)
                changed.append(lapsed)
        return tuple(changed)

    def expire_stale(self, ttl_seconds: int) -> Tuple[InputGroup, ...]:
        """Apply a caller-supplied ttl to the groups' member requests."""
        self._store.expire_stale_requests(ttl_seconds)
        return self.expire_due()

    @staticmethod
    def _request_group_id(request: InputRequest) -> str:
        return str((request.metadata or {}).get("group_id", "") or "")

    def resume_plan(self, group_id: str) -> Dict[str, Any]:
        """What a supervisor needs to resume the group's requesters.

        The plan names the run, the campaign, every distinct resume stage and
        the exact member request ids.  It authorizes nothing; it is a routing
        description for the existing resume path.
        """
        group = self._read(group_id)
        if group is None:
            raise InputGroupError("no input group with id %s" % group_id)
        requests = [self._store.get(rid) for rid in group.member_request_ids]
        campaigns = sorted({r.campaign_id for r in requests
                            if r is not None and r.campaign_id})
        stages = sorted({r.resume_stage for r in requests
                         if r is not None and r.resume_stage})
        return {
            "schema_version": GROUP_SCHEMA_VERSION,
            "group_id": group.group_id,
            "run_id": group.run_id,
            "campaign_ids": campaigns,
            "resume_stages": stages,
            "member_request_ids": list(group.member_request_ids),
            "status": group.status,
            "answer_present": bool(group.answer_digest),
            "answer_is_secret_reference": group.is_secure_reference,
            "authorization_implied": False,
        }

    # -- reading and recovery ---------------------------------------------

    def list_groups(self) -> Tuple[InputGroup, ...]:
        """Every durable group, in deterministic (created, id) order."""
        groups: Dict[str, InputGroup] = {}
        if self._root.is_dir():
            for path in sorted(self._root.glob("*.json")):
                try:
                    group = self._read(path.stem)
                except InputGroupCorrupt:
                    continue
                if group is not None:
                    groups[group.group_id] = group
        # Requests are authoritative: a request that names a group the index
        # does not know (or an index that was lost) is recovered here.
        for request in self._store.list_all():
            group_id = self._request_group_id(request)
            if not group_id or group_id in groups:
                continue
            recovered = self._rebuild_group(group_id)
            if recovered is not None:
                groups[group_id] = recovered
        return tuple(sorted(groups.values(),
                            key=lambda g: (g.created_epoch, g.group_id)))

    def _rebuild_group(self, group_id: str) -> Optional[InputGroup]:
        members = [r for r in self._store.list_all()
                   if self._request_group_id(r) == group_id]
        if not members:
            return None
        members.sort(key=lambda r: (r.created_epoch, r.request_id))
        canonical = next((r for r in members
                          if r.status == InputStatus.ANSWERED.value), members[0])
        answered_count = sum(
            1 for r in members if r.status == InputStatus.ANSWERED.value)
        expired_count = sum(
            1 for r in members if r.status == InputStatus.EXPIRED.value)
        cancelled_count = sum(
            1 for r in members if r.status == InputStatus.CANCELLED.value)
        if answered_count == len(members):
            status = GroupStatus.ANSWERED.value
        elif answered_count:
            status = GroupStatus.PARTIAL.value
        elif expired_count:
            status = GroupStatus.EXPIRED.value
        elif cancelled_count == len(members):
            status = GroupStatus.CANCELLED.value
        else:
            status = GroupStatus.PENDING.value
        key = str((canonical.metadata or {}).get("group_key", "") or "")
        return InputGroup(
            group_id=group_id, run_id=canonical.run_id, key=key,
            category=category_of(canonical.input_type),
            input_type=canonical.input_type,
            sensitivity=canonical.sensitivity,
            question=canonical.question, reason=canonical.reason,
            canonical_request_id=canonical.request_id,
            member_request_ids=tuple(r.request_id for r in members),
            status=status,
            created_epoch=min(r.created_epoch for r in members),
            updated_epoch=max(r.updated_epoch for r in members),
            expires_epoch=(min([r.expires_epoch for r in members
                                if r.expires_epoch])
                           if any(r.expires_epoch for r in members) else 0),
            answered_epoch=canonical.answered_epoch,
            response_redacted=canonical.response_redacted,
            campaign_id=canonical.campaign_id,
            resume_stages=tuple(sorted({r.resume_stage for r in members
                                        if r.resume_stage})))

    def status(self) -> Dict[str, Any]:
        """A short, honest description of the consolidated inbox."""
        groups = self.list_groups()
        requests = self._store.list_all()
        pending = [g for g in groups if g.is_pending]
        return {
            "schema_version": GROUP_SCHEMA_VERSION,
            "root": str(self._root),
            "requests": len(requests),
            "groups": len(groups),
            "pending_groups": len(pending),
            "answered_groups": len([g for g in groups
                                    if g.status == GroupStatus.ANSWERED.value]),
            "partial_groups": len([g for g in groups
                                   if g.status == GroupStatus.PARTIAL.value]),
            "expired_groups": len([g for g in groups
                                   if g.status == GroupStatus.EXPIRED.value]),
            "consolidation_ratio": (
                round(len(requests) / float(len(groups)), 3)
                if groups else 0.0),
            "authorization_implied": False,
        }


def validate_group_contract() -> Tuple[str, ...]:
    """Self-check: the grouping invariants hold in this interpreter."""
    violations: List[str] = []
    if group_id_for("run", "key") != group_id_for("run", "key"):
        violations.append("group ids are not deterministic")
    if group_id_for("run-a", "key") == group_id_for("run-b", "key"):
        violations.append("group ids do not bind the run")
    if group_key_for(input_type="credential_reference",
                     question="which credential?",
                     metadata={"credential_reference": "ref-a"}) \
            != "credential:ref-a":
        violations.append("an explicit credential reference is not the key")
    if group_key_for(input_type="text", question="Which asset?") \
            == group_key_for(input_type="text", question="Which path?"):
        violations.append("different questions collapsed into one key")
    return tuple(violations)
