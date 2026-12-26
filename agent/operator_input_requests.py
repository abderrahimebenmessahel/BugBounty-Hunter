"""Typed, durable operator input requests.

When a component of a run genuinely needs something only the operator has --
an approval reference, a tester identity, a missing configuration value, a
clarification -- it must not fail silently, invent a value, or restart the
campaign.  It records an *input request*, the run pauses at a durable
checkpoint, and the answer is routed back to the component that asked.

The rules this module enforces:

* **Correlation is exact.**  Every request carries a unique request id and
  the run id it belongs to.  Answering one request can never resume a
  different run, and a request id that does not match its run id is refused.
* **A request is information, not authority.**  The answer to an input
  request is *recorded*.  It never creates an authorization envelope, never
  widens a scope, and never bypasses a gate.  A program that needs an
  authorization envelope is blocked at that gate, not satisfied by an
  operator's answer to an unrelated question.
* **Secrets are never accepted here.**  A request whose sensitivity is
  ``secret_reference`` accepts only the *name* of a secret held in the
  project's own secure configuration, never the secret itself.  Independently
  of the declared type, an answer that looks like a credential is refused
  with an explanation rather than stored.
* **A wrong answer is a correctable error, not a lost run.**  An invalid
  answer leaves the request pending, records the attempt and the reason,
  and the operator can try again against the same request.

The store is pure stdlib and writes atomically, so a request survives a
crash of the process that created it and the same run can be recovered and
answered afterwards.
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

INPUT_REQUEST_SCHEMA_VERSION = "bbh-operator-input-request-v1"


class InputType(str, Enum):
    """What kind of answer the component is asking for.

    The categories are deliberately explicit so the operator's inbox can say
    *why* something is being asked for: ordinary configuration, a credential
    that must stay elsewhere, an operator decision, the final approval of an
    exact operation, or a review of a repair candidate.  Two kinds never
    authorize anything by themselves.
    """

    EMAIL = "email"
    TEXT = "text"
    CONFIG_VALUE = "config_value"
    CLARIFICATION = "clarification"
    APPROVAL_REFERENCE = "approval_reference"
    #: A credential or API token *name*: the secret itself is never accepted,
    #: stored, or logged (see ``SECRET_REFERENCE`` sensitivity).
    CREDENTIAL_REFERENCE = "credential_reference"
    #: An explicit approve/reject decision the operator must make.
    DECISION = "decision"
    #: The operator's review of a repair candidate (accept or reject).
    REPAIR_REVIEW = "repair_review"
    #: A blocker the operator must resolve outside the system.
    UNRESOLVABLE = "unresolvable"


class InputSensitivity(str, Enum):
    """How the answer may be persisted.

    ``NORMAL`` answers are stored verbatim; they are ordinary non-secret
    values such as an email address or an approval reference.
    ``SECRET_REFERENCE`` answers name a secret held elsewhere; the secret
    itself is never accepted, stored, or logged.
    """

    NORMAL = "normal"
    SECRET_REFERENCE = "secret_reference"


class InputStatus(str, Enum):
    """The lifecycle of one request."""

    PENDING = "pending"
    ANSWERED = "answered"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class InputRequestError(ValueError):
    """The request could not be created or answered as asked."""


class InputCorrelationError(InputRequestError):
    """The request id and the run id do not belong together."""


class InputValidationError(InputRequestError):
    """The answer does not satisfy the request's validation rules."""


#: A deliberately conservative address grammar: one "@", a dot in the
#: domain, no whitespace.  It is a shape check, not a deliverability claim.
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$")

#: A reference to a secret held in the project's secure configuration.  It
#: names the secret; it is never the secret.
_SECRET_REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")

#: Prefixes of well-known credential shapes.  An answer that starts with one
#: of these is refused rather than persisted, wherever it was sent.  The
#: vocabulary lives in :mod:`agent.secret_redaction`, which is the single
#: source of truth shared with the runtime's log and journal redaction: a
#: value refused here and a value masked there agree on what a secret is.
from agent.secret_redaction import (  # noqa: E402
    SECRET_SHAPED_PREFIXES as _SECRET_PREFIXES,
    contains_secret_assignment as _contains_secret_assignment,
    redact_mapping as _redact_mapping,
    redact_secrets as _redact_secrets,
)

#: Validation rules per input type.  ``min_length``/``max_length`` bound the
#: stored answer; ``pattern`` is an additional shape check.
_VALIDATION_RULES: Mapping[InputType, Mapping[str, Any]] = {
    InputType.EMAIL: {"min_length": 3, "max_length": 254,
                      "pattern": _EMAIL_RE.pattern,
                      "hint": "a single address, for example name@example.com"},
    InputType.TEXT: {"min_length": 1, "max_length": 2000,
                     "hint": "a short piece of text"},
    InputType.CONFIG_VALUE: {"min_length": 1, "max_length": 512,
                              "hint": "a single configuration value"},
    InputType.CLARIFICATION: {"min_length": 1, "max_length": 4000,
                              "hint": "your answer, in your own words"},
    InputType.APPROVAL_REFERENCE: {
        "min_length": 8, "max_length": 256,
        "pattern": r"^[A-Za-z0-9][A-Za-z0-9._:\-/]{7,255}$",
        "hint": ("the reference of the decision you already recorded "
                 "out of band (letters, digits, . : - / only)"),
    },
    InputType.CREDENTIAL_REFERENCE: {
        "min_length": 1, "max_length": 128,
        "pattern": _SECRET_REFERENCE_RE.pattern,
        "hint": ("the name of the configuration entry that holds the secret, "
                 "never the secret itself"),
    },
    InputType.DECISION: {
        "min_length": 1, "max_length": 200,
        "hint": "your decision, in a short phrase",
    },
    InputType.REPAIR_REVIEW: {
        "min_length": 1, "max_length": 2000,
        "hint": "accept or reject the repair candidate and say why",
    },
    InputType.UNRESOLVABLE: {
        "min_length": 1, "max_length": 2000,
        "hint": "what the operator must resolve outside the system",
    },
}

#: The input types that carry an operator *decision* rather than a plain
#: piece of information.  A caller may distinguish them, but neither kind
#: ever authorizes anything by itself.
#: Kinds that record an operator decision rather than plain information.
#: A caller may distinguish them, but neither kind ever authorizes anything
#: by itself: the approval that authorizes an operation is the one recorded
#: through the campaign engine's approval authority, and the campaign studio
#: asks for the operator's references explicitly.
_DECISION_TYPES = frozenset({InputType.APPROVAL_REFERENCE, InputType.DECISION,
                             InputType.REPAIR_REVIEW})

#: The operator-facing categories, in the order the release report lists
#: them.  A projection, not new semantics: each category maps to the kinds
#: above so the inbox can group pending work by what it is.
INPUT_CATEGORIES: Tuple[str, ...] = (
    "configuration", "credential", "decision", "final_approval",
    "repair_review", "unresolvable",
)

_CATEGORY_OF_TYPE = {
    InputType.CONFIG_VALUE: "configuration",
    InputType.TEXT: "configuration",
    InputType.EMAIL: "configuration",
    InputType.CREDENTIAL_REFERENCE: "credential",
    InputType.DECISION: "decision",
    InputType.APPROVAL_REFERENCE: "final_approval",
    InputType.REPAIR_REVIEW: "repair_review",
    InputType.UNRESOLVABLE: "unresolvable",
}


def category_of(input_type: str) -> str:
    """The operator-facing category of one request kind."""
    for kind, category in _CATEGORY_OF_TYPE.items():
        if kind.value == str(input_type):
            return category
    return "configuration"


def _default_epoch() -> int:
    import time
    return int(time.time())


def _looks_like_secret(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    if any(text.startswith(prefix) for prefix in _SECRET_PREFIXES):
        return True
    # A credential assignment is a secret even when the value has no known
    # provider prefix: ``password=hunter2`` is exactly the shape the prefix
    # scan alone missed.  A reference to a secret held elsewhere is not a
    # secret and is accepted by the sensitivity-specific grammar below.
    return _contains_secret_assignment(text)


@dataclass(frozen=True)
class InputRequest:
    """One durable request for operator input."""

    request_id: str
    run_id: str
    campaign_id: str
    component: str
    stage: str
    question: str
    reason: str
    input_type: str
    sensitivity: str
    required: bool
    status: str
    created_epoch: int
    updated_epoch: int
    validation: Mapping[str, Any] = field(default_factory=dict)
    attempts: int = 0
    last_error: str = ""
    answered_epoch: int = 0
    response: str = ""
    response_redacted: bool = False
    resume_stage: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)
    #: When this request stops being answerable; 0 means it never expires.
    #: Present so an operator can see the deadline, not just the creation.
    expires_epoch: int = 0

    @property
    def is_pending(self) -> bool:
        return self.status == InputStatus.PENDING.value

    @property
    def is_decision(self) -> bool:
        """True for an operator decision rather than plain information."""
        return self.input_type in {t.value for t in _DECISION_TYPES}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": INPUT_REQUEST_SCHEMA_VERSION,
            "request_id": self.request_id,
            "run_id": self.run_id,
            "campaign_id": self.campaign_id,
            "component": self.component,
            "stage": self.stage,
            "question": self.question,
            "reason": self.reason,
            "input_type": self.input_type,
            "sensitivity": self.sensitivity,
            "required": self.required,
            "status": self.status,
            "created_epoch": self.created_epoch,
            "updated_epoch": self.updated_epoch,
            "validation": dict(self.validation),
            "attempts": self.attempts,
            "last_error": self.last_error,
            "answered_epoch": self.answered_epoch,
            "response": self.response,
            "response_redacted": self.response_redacted,
            "resume_stage": self.resume_stage,
            "metadata": dict(self.metadata),
            "expires_epoch": self.expires_epoch,
        }

    def to_public_dict(self) -> Dict[str, Any]:
        """The operator-facing view.

        A secret-reference answer is never echoed back; only the fact that an
        answer was accepted is reported.
        """
        payload = self.to_dict()
        if self.sensitivity == InputSensitivity.SECRET_REFERENCE.value:
            payload["response"] = ""
            payload["response_redacted"] = True
        return payload

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "InputRequest":
        if str(payload.get("schema_version", "")) != INPUT_REQUEST_SCHEMA_VERSION:
            raise InputRequestError("input request schema mismatch")
        try:
            return cls(
                request_id=str(payload["request_id"]),
                run_id=str(payload["run_id"]),
                campaign_id=str(payload.get("campaign_id", "")),
                component=str(payload.get("component", "")),
                stage=str(payload.get("stage", "")),
                question=str(payload.get("question", "")),
                reason=str(payload.get("reason", "")),
                input_type=str(payload.get("input_type", InputType.TEXT.value)),
                sensitivity=str(payload.get("sensitivity",
                                            InputSensitivity.NORMAL.value)),
                required=bool(payload.get("required", True)),
                status=str(payload.get("status", InputStatus.PENDING.value)),
                created_epoch=int(payload.get("created_epoch", 0)),
                updated_epoch=int(payload.get("updated_epoch", 0)),
                validation=dict(payload.get("validation") or {}),
                attempts=int(payload.get("attempts", 0)),
                last_error=str(payload.get("last_error", "")),
                answered_epoch=int(payload.get("answered_epoch", 0)),
                response=str(payload.get("response", "")),
                response_redacted=bool(payload.get("response_redacted", False)),
                resume_stage=str(payload.get("resume_stage", "")),
                metadata=dict(payload.get("metadata") or {}),
                expires_epoch=int(payload.get("expires_epoch", 0) or 0),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise InputRequestError(
                "malformed input request: " + str(exc)) from exc


@dataclass(frozen=True)
class AnswerOutcome:
    """The result of an attempt to answer a request."""

    accepted: bool
    request_id: str
    run_id: str
    value: str = ""
    error: str = ""
    request: Optional[InputRequest] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "accepted": self.accepted,
            "request_id": self.request_id,
            "run_id": self.run_id,
            "error": self.error,
            "request": self.request.to_public_dict() if self.request else None,
        }


class OperatorInputStore:
    """Durable, atomic storage for operator input requests.

    One JSON file per request under ``<root>/<request_id>.json``.  Writes are
    atomic (temp file, fsync, replace) so a crash cannot leave a half-written
    request that would be silently misread as an answer.
    """

    def __init__(self, root_dir: str | Path,
                 current_epoch: Optional[Any] = None) -> None:
        self._root = Path(root_dir)
        self._lock = threading.RLock()
        self._now = current_epoch or _default_epoch

    @property
    def root(self) -> Path:
        return self._root

    def _path_for(self, request_id: str) -> Path:
        safe = "".join(ch for ch in str(request_id)
                       if ch.isalnum() or ch in "-_") or "request"
        return self._root / ("%s.json" % safe)

    def _write(self, request: InputRequest) -> None:
        self._root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(request.to_dict(), sort_keys=True,
                             ensure_ascii=False).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(self._root),
                                            prefix=".input-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, self._path_for(request.request_id))
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def expire_stale_requests(self, ttl_seconds: int) -> Tuple[InputRequest, ...]:
        """Mark every request left pending past its ttl as EXPIRED.

        ``InputStatus.EXPIRED`` existed but nothing ever set it, so a request
        the operator never answered stayed pending forever and could be
        answered arbitrarily late -- against a run whose state may have moved
        on.  This makes expiry real and fail-closed: an expired request is
        refused, and the operator must issue a fresh one.

        Only PENDING requests are touched: an answered, cancelled or already
        expired request is final and is never rewritten.
        """
        expired = []
        with self._lock:
            for request in self.list_all():
                if request.status != InputStatus.PENDING.value:
                    continue
                if int(self._now()) - int(request.created_epoch) < int(ttl_seconds):
                    continue
                lapsed = replace(
                    request,
                    status=InputStatus.EXPIRED.value,
                    updated_epoch=int(self._now()),
                    last_error="not answered within %d seconds" % int(ttl_seconds))
                self._write(lapsed)
                expired.append(lapsed)
        return tuple(expired)

    def _read(self, request_id: str) -> Optional[InputRequest]:
        path = self._path_for(request_id)
        if not path.is_file():
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise InputRequestError(
                "input request %s is unreadable: %s" % (request_id, exc)) from exc
        return InputRequest.from_dict(payload)

    # -- writing ---------------------------------------------------------

    def create(self, *, run_id: str, component: str, stage: str,
               question: str, reason: str,
               input_type: InputType = InputType.TEXT,
               sensitivity: InputSensitivity = InputSensitivity.NORMAL,
               required: bool = True,
               campaign_id: str = "",
               resume_stage: str = "",
               metadata: Optional[Mapping[str, Any]] = None,
               request_id: str = "",
               ttl_seconds: int = 0) -> InputRequest:
        """Record a new request.  The id is deterministic per (run, stage)."""
        if not run_id:
            raise InputRequestError("an input request must name its run")
        if not question.strip():
            raise InputRequestError("an input request must carry a question")
        if not isinstance(input_type, InputType):
            raise InputRequestError("input_type must be an InputType")
        if not isinstance(sensitivity, InputSensitivity):
            raise InputRequestError("sensitivity must be an InputSensitivity")
        if input_type == InputType.CREDENTIAL_REFERENCE \
                and sensitivity != InputSensitivity.SECRET_REFERENCE:
            # A credential-reference request is about a secret; treating it
            # as a normal answer would persist whatever the operator typed.
            sensitivity = InputSensitivity.SECRET_REFERENCE
        if sensitivity == InputSensitivity.SECRET_REFERENCE \
                and input_type == InputType.EMAIL:
            raise InputRequestError(
                "an email address is not a secret reference; declare the "
                "sensitivity that matches what is actually being asked for")
        with self._lock:
            safe_question = _redact_secrets(question)
            safe_reason = _redact_secrets(reason or "")
            safe_metadata = _redact_mapping(dict(metadata or {}))
            identifier = request_id or self._derive_id(run_id, component, stage)
            existing = self._read(identifier)
            now = int(self._now())
            if existing is not None and existing.run_id != run_id:
                # An explicit request id may collide across runs.  Returning
                # or updating the other run's request would route an answer
                # to the wrong place; correlation is exact.
                raise InputCorrelationError(
                    "input request %s belongs to run %s, not %s"
                    % (identifier, existing.run_id, run_id))
            if existing is not None:
                if existing.status == InputStatus.ANSWERED.value:
                    return existing
                if existing.status == InputStatus.EXPIRED.value:
                    # A lapsed request is final, but the documented recovery
                    # is "issue a fresh request".  The deterministic id cannot
                    # be reused, so a re-issue gets a derived successor id;
                    # the expired record stays on disk as the audit of the
                    # question the operator did not answer in time.
                    if request_id:
                        raise InputRequestError(
                            "request %s is expired and cannot be re-created "
                            "under the same id; omit request_id to re-issue it"
                            % identifier)
                    identifier = self._derive_reissue_id(identifier, now)
                    existing = self._read(identifier)
                    if existing is not None:
                        raise InputRequestError(
                            "the re-issued request %s already exists in state "
                            "%s" % (identifier, existing.status))
                elif existing.status != InputStatus.PENDING.value:
                    raise InputRequestError(
                        "request %s is %s and cannot be re-created"
                        % (identifier, existing.status))
            if existing is not None:
                # Keep the original question and creation time; refresh the
                # stage and the reason so a resumed run explains itself.
                updated = replace(
                    existing,
                    campaign_id=campaign_id or existing.campaign_id,
                    component=component or existing.component,
                    stage=stage or existing.stage,
                    question=safe_question or existing.question,
                    reason=safe_reason or existing.reason,
                    updated_epoch=now,
                    resume_stage=resume_stage or existing.resume_stage,
                    metadata={**dict(existing.metadata), **safe_metadata},
                )
                self._write(updated)
                return updated
            rules = dict(_VALIDATION_RULES.get(input_type, {}))
            request = InputRequest(
                request_id=identifier,
                run_id=run_id,
                campaign_id=campaign_id,
                component=component,
                stage=stage,
                question=safe_question,
                reason=safe_reason,
                input_type=input_type.value,
                sensitivity=sensitivity.value,
                required=required,
                status=InputStatus.PENDING.value,
                created_epoch=now,
                updated_epoch=now,
                validation=rules,
                resume_stage=resume_stage or stage,
                metadata=safe_metadata,
                expires_epoch=(now + int(ttl_seconds)) if int(ttl_seconds) > 0
                else 0,
            )
            self._write(request)
            return request

    def _derive_reissue_id(self, base_id: str, now: int) -> str:
        """A successor id for a lapsed request (the base id stays final)."""
        material = "%s|%d" % (base_id, int(now))
        return base_id + "-r" + hashlib.sha256(
            material.encode("utf-8")).hexdigest()[:8]

    def _derive_id(self, run_id: str, component: str, stage: str) -> str:
        material = "%s|%s|%s|%s" % (INPUT_REQUEST_SCHEMA_VERSION, run_id,
                                    component, stage)
        return "ireq-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]

    def answer(self, request_id: str, value: str, *,
               run_id: str = "") -> AnswerOutcome:
        """Record an answer, validating it against the request's rules.

        An invalid answer leaves the request pending and records the reason,
        so the operator can correct it against the same request.  A request
        id that does not belong to ``run_id`` is refused outright.
        """
        with self._lock:
            request = self._read(request_id)
            if request is None:
                return AnswerOutcome(False, request_id, run_id,
                                     error="no input request with id %s"
                                           % request_id)
            if run_id and request.run_id != run_id:
                raise InputCorrelationError(
                    "input request %s belongs to run %s, not %s"
                    % (request_id, request.run_id, run_id))
            if request.status == InputStatus.PENDING.value \
                    and request.expires_epoch \
                    and int(self._now()) >= int(request.expires_epoch):
                # The deadline is enforced at the answer, not only by a
                # separate sweep a caller might never run.  A late answer is
                # refused because the run may have moved on; the durable
                # record is corrected so the inbox cannot show it as pending.
                lapsed = replace(
                    request,
                    status=InputStatus.EXPIRED.value,
                    updated_epoch=int(self._now()),
                    last_error=("the answer arrived after the request's "
                                "deadline epoch %d"
                                % int(request.expires_epoch)))
                self._write(lapsed)
                return AnswerOutcome(False, request.request_id, request.run_id,
                                     error=("input request %s expired; issue a "
                                            "fresh request rather than answering "
                                            "the stale one" % request_id),
                                     request=lapsed)
            if request.status == InputStatus.ANSWERED.value:
                return AnswerOutcome(True, request.request_id, request.run_id,
                                     value=request.response, request=request)
            if (request.status == InputStatus.EXPIRED.value):
                # A stale answer is refused rather than honoured: the run may
                # have moved on, and honouring it could resume work the
                # operator no longer intends.
                return AnswerOutcome(False, request.request_id, request.run_id,
                                     error=("input request %s expired; issue a "
                                            "fresh request rather than answering "
                                            "the stale one" % request_id),
                                     request=request)
            if request.status != InputStatus.PENDING.value:
                return AnswerOutcome(False, request.request_id, request.run_id,
                                     error="input request %s is %s"
                                           % (request_id, request.status),
                                     request=request)
            try:
                cleaned = self._validate(request, value)
            except InputValidationError as exc:
                failed = replace(request,
                                 attempts=request.attempts + 1,
                                 last_error=str(exc),
                                 updated_epoch=int(self._now()))
                self._write(failed)
                return AnswerOutcome(False, request.request_id, request.run_id,
                                     error=str(exc), request=failed)
            accepted = replace(
                request,
                status=InputStatus.ANSWERED.value,
                response=cleaned,
                response_redacted=(
                    request.sensitivity == InputSensitivity.SECRET_REFERENCE.value),
                answered_epoch=int(self._now()),
                updated_epoch=int(self._now()),
                last_error="",
                attempts=request.attempts + 1)
            self._write(accepted)
            return AnswerOutcome(True, accepted.request_id, accepted.run_id,
                                 value=cleaned, request=accepted)

    def _validate(self, request: InputRequest, value: str) -> str:
        text = "" if value is None else str(value)
        stripped = text.strip()
        if request.required and not stripped:
            raise InputValidationError("an answer is required")
        if not stripped:
            return ""
        if _looks_like_secret(stripped):
            raise InputValidationError(
                "this answer looks like a credential, so it was not stored. "
                "Keep the secret in the project's own secure configuration "
                "and answer with the name of that configuration entry "
                "instead.")
        if _redact_secrets(stripped) != stripped:
            # A secret-shaped token embedded in an otherwise ordinary answer
            # is refused, not silently masked: the operator must know that
            # the value was not stored as typed.
            raise InputValidationError(
                "this answer contains a credential-shaped value, so it was "
                "not stored. Keep the secret in the project's own secure "
                "configuration and answer with the name of that "
                "configuration entry instead.")
        rules = request.validation or _VALIDATION_RULES.get(
            InputType(request.input_type), {})
        minimum = int(rules.get("min_length", 1))
        maximum = int(rules.get("max_length", 4096))
        if len(stripped) < minimum:
            raise InputValidationError(
                "the answer must be at least %d character(s) long" % minimum)
        if len(stripped) > maximum:
            raise InputValidationError(
                "the answer must be at most %d character(s) long" % maximum)
        pattern = rules.get("pattern")
        if pattern and not re.match(pattern, stripped):
            raise InputValidationError(
                "the answer is not in the expected form: %s"
                % rules.get("hint", "check the requested format"))
        if request.sensitivity == InputSensitivity.SECRET_REFERENCE.value:
            if not _SECRET_REFERENCE_RE.match(stripped):
                raise InputValidationError(
                    "answer with the name of the configuration entry that "
                    "holds the secret, not the secret itself")
        return stripped

    def cancel(self, request_id: str, reason: str = "") -> Optional[InputRequest]:
        """Cancel a pending request (the run no longer needs it)."""
        with self._lock:
            request = self._read(request_id)
            if request is None:
                return None
            if request.status == InputStatus.ANSWERED.value:
                return request
            cancelled = replace(
                request,
                status=InputStatus.CANCELLED.value,
                last_error=reason or ("cancelled: " + reason),
                updated_epoch=int(self._now()),
            )
            self._write(cancelled)
            return cancelled

    # -- reading ---------------------------------------------------------

    def get(self, request_id: str) -> Optional[InputRequest]:
        return self._read(request_id)

    def list_all(self) -> Tuple[InputRequest, ...]:
        """Every stored request, in a deterministic order."""
        if not self._root.is_dir():
            return ()
        out: List[InputRequest] = []
        for path in sorted(self._root.glob("*.json")):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                out.append(InputRequest.from_dict(payload))
            except (OSError, json.JSONDecodeError, InputRequestError):
                # A request that cannot be read is not silently dropped: it
                # stays on disk and is reported by the store's own status.
                continue
        return tuple(sorted(out, key=lambda r: (r.created_epoch, r.request_id)))

    def list_pending(self, run_id: str = "") -> Tuple[InputRequest, ...]:
        """Every actionable pending request, optionally for one run.

        A pending request whose own deadline has passed is not actionable:
        returning it would invite an answer the store must refuse.  The
        durable status is corrected by :meth:`expire_due_requests`; this
        read excludes the lapsed row even before that sweep runs.
        """
        now = int(self._now())
        return tuple(
            r for r in self.list_all()
            if r.is_pending
            and not (r.expires_epoch and now >= int(r.expires_epoch))
            and (not run_id or r.run_id == run_id))

    def expire_due_requests(self) -> Tuple[InputRequest, ...]:
        """Mark every pending request past its own ``expires_epoch`` expired.

        This is the per-request deadline sweep.  ``expire_stale_requests``
        applies a caller-supplied ttl to requests that carry no deadline;
        this one honours the deadline recorded when the request was created.
        Both are idempotent and never rewrite a final request.
        """
        expired: List[InputRequest] = []
        now = int(self._now())
        with self._lock:
            for request in self.list_all():
                if request.status != InputStatus.PENDING.value:
                    continue
                if not request.expires_epoch:
                    continue
                if now < int(request.expires_epoch):
                    continue
                lapsed = replace(
                    request,
                    status=InputStatus.EXPIRED.value,
                    updated_epoch=now,
                    last_error=("not answered before deadline epoch %d"
                                % int(request.expires_epoch)))
                self._write(lapsed)
                expired.append(lapsed)
        return tuple(expired)

    def pending_for(self, run_id: str, stage: str = "") -> Optional[InputRequest]:
        """The pending request for one run (and optionally one stage)."""
        for request in self.list_pending(run_id):
            if not stage or request.stage == stage:
                return request
        return None

    def answered_for(self, run_id: str, stage: str = "") -> Optional[InputRequest]:
        """The answered request for one run (and optionally one stage)."""
        for request in self.list_all():
            if request.run_id != run_id:
                continue
            if request.status != InputStatus.ANSWERED.value:
                continue
            if stage and request.stage != stage:
                continue
            return request
        return None

    def status(self) -> Dict[str, Any]:
        """A short, honest description of what the store holds."""
        requests = self.list_all()
        unreadable = 0
        if self._root.is_dir():
            for path in sorted(self._root.glob("*.json")):
                try:
                    with open(path, "r", encoding="utf-8") as handle:
                        payload = json.load(handle)
                    InputRequest.from_dict(payload)
                except (OSError, json.JSONDecodeError, InputRequestError):
                    unreadable += 1
        return {
            "schema_version": INPUT_REQUEST_SCHEMA_VERSION,
            "root": str(self._root),
            "total": len(requests),
            "pending": len([r for r in requests if r.is_pending]),
            "answered": len([r for r in requests
                             if r.status == InputStatus.ANSWERED.value]),
            "cancelled": len([r for r in requests
                              if r.status == InputStatus.CANCELLED.value]),
            "expired": len([r for r in requests
                            if r.status == InputStatus.EXPIRED.value]),
            "unreadable": unreadable,
        }


def validate_input_request_contract() -> Tuple[str, ...]:
    """Self-check: this module's invariants hold in this interpreter."""
    violations: List[str] = []
    for input_type in InputType:
        if input_type not in _VALIDATION_RULES:
            violations.append("no validation rules for " + input_type.value)
    for prefix in _SECRET_PREFIXES:
        if not prefix:
            violations.append("empty secret prefix")
    if InputType.EMAIL.value not in {t.value for t in InputType}:
        violations.append("email input type is missing")
    return tuple(violations)
