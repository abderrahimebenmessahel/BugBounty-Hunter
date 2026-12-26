"""Test-state readiness: may this exact operation execute *meaningfully*?

Contract C6 of ``docs/program/INTERFACE_CONTRACTS.md`` (``bbh-test-state-v1``).

Why this module exists
----------------------
Every other gate answers "is this operation *authorized*?".  This one answers a
different question: "are the conditions of the *test* valid, so that whatever we
observe will mean something?".  An authorized request whose principal is not
actually provisioned, or whose session is known-expired, still returns an HTTP
response -- and that response is worthless as evidence while looking perfectly
real.  That is the failure mode this gate removes.

The three honesty rules it enforces
-----------------------------------
1. **Unknown is not ready.**  A precondition whose state could not be
   established is ``satisfied=None``, and the readiness is *not* ready, with a
   blocking reason that says so.  ``None`` is never coerced to ``True``.
2. **Readiness is evaluated, never asserted.**  The only way to obtain an
   object with ``ready=True`` is for every precondition result passed in to be
   ``satisfied is True``.  ``__post_init__`` re-derives the verdict and refuses
   an object that claims more than its own inputs support, so a caller cannot
   hand-build a ready state.
3. **Readiness is bound to one exact operation.**  The fingerprint covers the
   operation fingerprint from ``agent.campaign_scheduler.operation_fingerprint``
   and the principal reference.  Change any bound field and the readiness is
   *stale*: it does not transfer to the new operation, matching the approval
   binding rule in ``agent/campaign_authorization_envelope``.

What this module is not
-----------------------
It is not an executor, a transport, an authority, or an evidence store.  It
performs no I/O, holds no credentials (a *reference* only), and grants nothing:
a ready result is a necessary condition for a meaningful test, never a
permission to run one.  Authorization is still the envelope's and the
Guardian's business.

Offline, deterministic, stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple
import hashlib
import re

TEST_STATE_SCHEMA_VERSION = "bbh-test-state-v1"

#: Domain tag for the readiness fingerprint.  Changing this invalidates every
#: stored readiness, which is why it is a constant and not an argument.
READINESS_FINGERPRINT_DOMAIN = "bbh-test-state-readiness-v1"

#: A readiness with no deadline is an unbounded claim about a mutable world, so
#: one is required.  Callers choose the horizon; this is only the sanity ceiling.
MAX_TTL_SECONDS = 7 * 24 * 60 * 60


class TestStateError(ValueError):
    """A readiness object could not be constructed or is not usable.

    Every raise site states the specific rule, because a caller that cannot see
    *why* it was refused will guess -- and a guessed test state is exactly the
    defect this module exists to prevent.
    """

    #: The name starts with ``Test`` because it reads as English, not because it
    #: is a test case.  Opt out of pytest collection explicitly so importing
    #: this module cannot add a collection warning (or a phantom "test").
    __test__ = False


# ---------------------------------------------------------------------------
# Secret-shape guard
# ---------------------------------------------------------------------------

#: Heuristic credential carriers.  This is a guard rail, not a proof: it cannot
#: prove a string is secret-free (no pattern can).  It exists so an obviously
#: pasted token is refused at construction instead of being written into a
#: durable readiness record, which is what the charter forbids.
_SECRET_SHAPED = (
    re.compile(r"(?i)\bbearer\s+\S+"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}"),                    # JWT
    re.compile(r"(?i)\b(ghp_|gho_|ghs_|ghu_|github_pat_)"),   # GitHub
    re.compile(r"(?i)\bsk-[A-Za-z0-9_-]{10,}"),               # OpenAI-style
    re.compile(r"(?i)\b(AKIA|ASIA)[0-9A-Z]{12,}"),            # AWS key id
    re.compile(r"(?i)\bxox[baprs]-[A-Za-z0-9-]{10,}"),        # Slack
    re.compile(r"(?i)\b(password|passwd|secret|token|cookie|"
               r"authorization)\s*[:=]\s*\S+"),
    re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"),                  # long base64 blob
)


def _reject_secret_shaped(value: str, field_name: str) -> None:
    """Refuse a value that looks like it carries a credential.

    A digest-shaped reference (32-128 hex characters) is explicitly ADMITTED:
    the durable evidence and fingerprint references this project stores are
    exactly that shape, and refusing them would make the guard useless by
    refusing every legitimate record.
    """
    if not isinstance(value, str):
        raise TestStateError("%s must be a string" % field_name)
    if not value:
        return
    if re.fullmatch(r"[0-9a-fA-F]{32,128}", value):
        return
    for pattern in _SECRET_SHAPED:
        if pattern.search(value):
            raise TestStateError(
                "%s looks like it carries a credential; this record stores "
                "an opaque reference, never a secret" % field_name)


# ---------------------------------------------------------------------------
# One precondition's outcome
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PreconditionResult:
    """The evaluated state of one precondition.

    ``satisfied`` is deliberately tri-state:

    * ``True``  -- established, with ``evidence_id`` naming what established it;
    * ``False`` -- established as *not* holding;
    * ``None``  -- **could not be established**.  Never treated as satisfied.
    """

    name: str
    satisfied: Optional[bool]
    evidence_id: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise TestStateError("a precondition needs a non-empty name")
        if self.satisfied is not None and not isinstance(self.satisfied, bool):
            raise TestStateError(
                "precondition %r: satisfied must be True, False or None"
                % self.name)
        _reject_secret_shaped(self.evidence_id, "precondition evidence_id")
        _reject_secret_shaped(self.detail, "precondition detail")
        if self.satisfied is True and not self.evidence_id.strip():
            # A satisfied precondition with nothing behind it is an assertion,
            # not an evaluation.  This is the single most important refusal in
            # this module: it makes "I checked and it is fine" impossible
            # without naming the check.
            raise TestStateError(
                "precondition %r claims satisfied=True with no evidence_id; "
                "a satisfied precondition must name what established it"
                % self.name)

    @property
    def blocking_reason(self) -> str:
        """Why this precondition blocks readiness ("" when it does not)."""
        if self.satisfied is True:
            return ""
        if self.satisfied is False:
            return "%s: not satisfied" % self.name
        return "%s: UNKNOWN (could not be established)" % self.name

    def to_dict(self) -> dict:
        return {"name": self.name,
                "satisfied": self.satisfied,
                "evidence_id": self.evidence_id,
                "detail": self.detail}


# ---------------------------------------------------------------------------
# The readiness record
# ---------------------------------------------------------------------------


def _readiness_fingerprint(*, operation_fingerprint: str, principal_ref: str,
                           preconditions: Sequence[PreconditionResult],
                           evaluated_epoch: int, expires_epoch: int) -> str:
    """Deterministic digest over exactly the decision inputs, none secret."""
    ordered = sorted(preconditions, key=lambda p: p.name)
    payload = "|".join([
        READINESS_FINGERPRINT_DOMAIN,
        operation_fingerprint,
        principal_ref,
        repr([(p.name, p.satisfied, p.evidence_id) for p in ordered]),
        str(evaluated_epoch),
        str(expires_epoch),
    ])
    return "tsr-" + hashlib.sha256(
        payload.encode("utf-8", errors="replace")).hexdigest()[:32]


@dataclass(frozen=True)
class TestStateReadiness:
    """The evaluated readiness of ONE exact operation's test state.

    Construct through :func:`evaluate_test_state`.  Direct construction is
    permitted only so a persisted record can be rebuilt, and
    ``__post_init__`` refuses a record whose own fields contradict each other.
    """

    #: See ``TestStateError.__test__``: a domain name, not a test case.
    __test__ = False

    readiness_id: str
    operation_fingerprint: str
    principal_ref: str
    preconditions: Tuple[PreconditionResult, ...]
    ready: bool
    blocking_reasons: Tuple[str, ...]
    evaluated_epoch: int
    expires_epoch: int
    fingerprint: str = ""
    schema_version: str = TEST_STATE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.operation_fingerprint, str) \
                or not self.operation_fingerprint.strip():
            raise TestStateError(
                "a readiness must bind an exact operation fingerprint")
        if not isinstance(self.principal_ref, str) or not self.principal_ref.strip():
            raise TestStateError("a readiness must name a principal reference")
        _reject_secret_shaped(self.principal_ref, "principal_ref")
        if self.schema_version != TEST_STATE_SCHEMA_VERSION:
            raise TestStateError(
                "unsupported readiness schema: %r" % (self.schema_version,))

        preconditions = tuple(self.preconditions)
        if not preconditions:
            # A readiness with nothing evaluated would be vacuously ready --
            # the exact overclaim this module exists to prevent.
            raise TestStateError(
                "a readiness must evaluate at least one precondition; an empty "
                "evaluation is not readiness")
        names = [p.name for p in preconditions]
        if len(set(names)) != len(names):
            raise TestStateError(
                "duplicate precondition names: %r" % (sorted(names),))
        for p in preconditions:
            if not isinstance(p, PreconditionResult):
                raise TestStateError(
                    "preconditions must be PreconditionResult instances")

        # Re-derive the verdict from the inputs and refuse a contradiction.
        derived_ready = all(p.satisfied is True for p in preconditions)
        derived_reasons = tuple(p.blocking_reason for p in preconditions
                                if p.satisfied is not True)
        if bool(self.ready) != derived_ready:
            raise TestStateError(
                "readiness claims ready=%r but its own preconditions derive "
                "%r; a readiness may never overclaim its inputs"
                % (self.ready, derived_ready))
        if tuple(self.blocking_reasons) != derived_reasons:
            raise TestStateError(
                "readiness blocking_reasons do not match its preconditions")
        if derived_ready and derived_reasons:
            raise TestStateError(
                "a ready readiness cannot carry blocking reasons")
        if not derived_ready and not derived_reasons:
            raise TestStateError(
                "a not-ready readiness must name what blocked it")

        if int(self.expires_epoch) <= int(self.evaluated_epoch):
            raise TestStateError(
                "a readiness must expire after it was evaluated")
        if int(self.expires_epoch) - int(self.evaluated_epoch) > MAX_TTL_SECONDS:
            raise TestStateError(
                "readiness horizon exceeds the %d-second ceiling"
                % MAX_TTL_SECONDS)

        computed = _readiness_fingerprint(
            operation_fingerprint=self.operation_fingerprint,
            principal_ref=self.principal_ref,
            preconditions=preconditions,
            evaluated_epoch=int(self.evaluated_epoch),
            expires_epoch=int(self.expires_epoch))
        # Recompute on every load: a stored mismatch is a tamper attempt, not a
        # record to be trusted at face value (same rule as the envelope).
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise TestStateError(
                "readiness fingerprint mismatch: the record was altered after "
                "evaluation")

    # -- queries ---------------------------------------------------------

    def is_expired(self, now_epoch: int) -> bool:
        return int(now_epoch) >= int(self.expires_epoch)

    def is_stale(self, operation_fingerprint: str) -> bool:
        """True when this readiness belongs to a different operation."""
        return str(operation_fingerprint) != self.operation_fingerprint

    def unknown_preconditions(self) -> Tuple[str, ...]:
        """The preconditions whose state could not be established."""
        return tuple(p.name for p in self.preconditions if p.satisfied is None)

    def permits_execution(self, *, operation_fingerprint: str,
                          now_epoch: int) -> Tuple[bool, str]:
        """May an execution proceed on *this* readiness, right now?

        Returns ``(True, "")`` only when the readiness is ready, unexpired, and
        bound to the operation being attempted.  The returned string is the
        reason for a refusal and is always non-empty when the first value is
        ``False`` -- a refusal the operator cannot read is not a refusal.
        """
        if self.is_stale(operation_fingerprint):
            return (False,
                    "readiness belongs to operation %r, not %r: re-evaluate "
                    "the test state for the exact operation being attempted"
                    % (self.operation_fingerprint, operation_fingerprint))
        if self.is_expired(now_epoch):
            return (False,
                    "readiness expired at %d (now %d): re-evaluate the test "
                    "state" % (self.expires_epoch, now_epoch))
        if not self.ready:
            return (False, "test state is not ready: "
                    + "; ".join(self.blocking_reasons))
        return (True, "")

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "readiness_id": self.readiness_id,
            "operation_fingerprint": self.operation_fingerprint,
            "principal_ref": self.principal_ref,
            "preconditions": [p.to_dict() for p in self.preconditions],
            "ready": self.ready,
            "blocking_reasons": list(self.blocking_reasons),
            "evaluated_epoch": self.evaluated_epoch,
            "expires_epoch": self.expires_epoch,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "TestStateReadiness":
        """Rebuild a persisted readiness; the fingerprint is re-derived."""
        rows = payload.get("preconditions") or ()
        preconditions = tuple(
            PreconditionResult(name=str(row.get("name", "")),
                               satisfied=row.get("satisfied"),
                               evidence_id=str(row.get("evidence_id", "") or ""),
                               detail=str(row.get("detail", "") or ""))
            for row in rows)
        return cls(
            readiness_id=str(payload.get("readiness_id", "")),
            operation_fingerprint=str(
                payload.get("operation_fingerprint", "")),
            principal_ref=str(payload.get("principal_ref", "")),
            preconditions=preconditions,
            ready=bool(payload.get("ready")),
            blocking_reasons=tuple(
                str(r) for r in payload.get("blocking_reasons") or ()),
            evaluated_epoch=int(payload.get("evaluated_epoch", 0) or 0),
            expires_epoch=int(payload.get("expires_epoch", 0) or 0),
            fingerprint=str(payload.get("fingerprint", "") or ""),
            schema_version=str(
                payload.get("schema_version", TEST_STATE_SCHEMA_VERSION)),
        )


# ---------------------------------------------------------------------------
# The only producer
# ---------------------------------------------------------------------------


def evaluate_test_state(
    *,
    operation_fingerprint: str,
    principal_ref: str,
    preconditions: Iterable[PreconditionResult],
    evaluated_epoch: int,
    ttl_seconds: int = 3600,
) -> TestStateReadiness:
    """Evaluate readiness for one exact operation.  The only producer.

    The verdict is derived here and nowhere else, so "the test state is ready"
    is always the consequence of named evaluations rather than a caller's
    opinion.
    """
    results = tuple(preconditions)
    if not results:
        raise TestStateError(
            "cannot evaluate readiness with no preconditions; an empty "
            "evaluation is not readiness")
    if ttl_seconds <= 0:
        raise TestStateError("ttl_seconds must be positive")

    ready = all(p.satisfied is True for p in results)
    reasons = tuple(p.blocking_reason for p in results
                    if p.satisfied is not True)
    expires = int(evaluated_epoch) + int(ttl_seconds)

    # Content-addressed, deterministic: the same evaluation of the same
    # operation yields the same id, so a duplicate evaluation is recognisable
    # rather than looking like new information.
    digest = _readiness_fingerprint(
        operation_fingerprint=operation_fingerprint,
        principal_ref=principal_ref,
        preconditions=results,
        evaluated_epoch=int(evaluated_epoch),
        expires_epoch=expires)

    return TestStateReadiness(
        readiness_id="tsr-id-" + digest[len("tsr-"):],
        operation_fingerprint=operation_fingerprint,
        principal_ref=principal_ref,
        preconditions=results,
        ready=ready,
        blocking_reasons=reasons,
        evaluated_epoch=int(evaluated_epoch),
        expires_epoch=expires,
    )


def readiness_summary(readiness: Optional[TestStateReadiness]) -> dict:
    """A compact, secret-free projection for a GUI/console payload.

    ``None`` is reported as "never evaluated" rather than as ready or not
    ready: an absent evaluation is not a passing one.
    """
    if readiness is None:
        return {"schema_version": TEST_STATE_SCHEMA_VERSION,
                "evaluated": False,
                "ready": False,
                "detail": "the test state was never evaluated",
                "blocking_reasons": ["test state: NEVER EVALUATED"]}
    return {
        "schema_version": readiness.schema_version,
        "evaluated": True,
        "ready": readiness.ready,
        "readiness_id": readiness.readiness_id,
        "operation_fingerprint": readiness.operation_fingerprint,
        "principal_ref": readiness.principal_ref,
        "evaluated_epoch": readiness.evaluated_epoch,
        "expires_epoch": readiness.expires_epoch,
        "fingerprint": readiness.fingerprint,
        "unknown_preconditions": list(readiness.unknown_preconditions()),
        "blocking_reasons": list(readiness.blocking_reasons),
    }
