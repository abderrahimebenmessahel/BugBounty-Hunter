"""Campaign manager: the multi-campaign operator layer (campaign-manager task).

This module sits *above* :mod:`agent.campaign_lifecycle` and orchestrates it.
It is a manager of campaigns, not a manager of authority: every security
sensitive responsibility stays exactly where it already lives.

Delegated, never duplicated:

* scope validation           -> ScopeValidator (via BoundedCampaignCoordinator)
* authorization              -> agent.campaign_authorization_envelope
* transport / execution      -> Phase 31 LiveValidationRunner (caller supplied)
* budget accounting          -> CampaignAuthorizationEnvelope + CampaignSession
* approval validation        -> the recorded approval binding the operator
                                supplies out of band; this manager records it,
                                it never decides it
* provenance validation      -> the envelope's own issuance authority
* credential handling        -> the existing credential boundary (untouched)

What this module DOES own: the multi-campaign registry, the campaign state
machine, the append-only timeline ledger, campaign isolation, deterministic
readiness, and the 16-gate pre-execution check sequence.

Security shape (all structural):

* Campaign state is DERIVED from persisted facts, never stored as mutable
  state.  A GUI cannot mutate it, because there is no setter -- calling
  ``derive_state`` again from the same disk always yields the same answer.
* The ledger is a hash-chained append-only JSONL: rewriting or deleting any
  event breaks the chain and the whole campaign refuses as FAILED_CLOSED.
  Corrupt state is never silently repaired.
* Cross-program references fail closed: an envelope, target or program id
  that does not match the campaign's own record is refused before the
  coordinator is ever asked.
* ``execute`` runs sixteen named gates in order.  The first FAIL stops the
  whole sequence; no request is issued.  The gates *re-verify*; they never
  substitute for the coordinator's own live envelope validation.
* The manager never imports a network primitive and cannot construct an
  envelope.  Envelopes are received, validated and handed down.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeRefusal,
)
from agent.campaign_lifecycle import (
    AutonomyViolation, BoundedCampaignCoordinator, CampaignAutonomyLevel,
    CampaignSession, FIRST_CAMPAIGN_CAPABILITY, FIRST_CAMPAIGN_OBJECTIVE,
    _campaign_id,
)
from agent.campaign_target_selection import (
    TargetDiscovery, TargetSelectionDecision, discover_campaign_targets,
    inspect_retained_evidence, rank_campaign_targets,
)
from agent.missing_authority_record import missing_authority_from_outcome

MANAGER_SCHEMA_VERSION = "bbh-campaign-manager-v1"
MANAGER_POLICY_VERSION = "bounded-campaign-manager-v1"
RECORD_SCHEMA_VERSION = "bbh-campaign-record-v1"
LEDGER_SCHEMA_VERSION = "bbh-campaign-ledger-v1"

#: The events that may appear in a campaign ledger.  Each is a fact that was
#: observed at a point in time; none of them is authority.
LEDGER_KINDS: FrozenSet[str] = frozenset({
    "created", "started", "discovered", "inspected", "selected", "planned",
    "approval_requested", "approval_recorded", "authorization_requested",
    "envelope_received", "envelope_validated", "executing",
    "phase31_runner_returned", "evidence_retained",
    "assessed", "needs_more_evidence", "replanned", "paused", "resumed",
    "closed", "refused", "gate_failed",
    # An exhausted envelope replaced by a fresh, separately authorized one.
    # Recorded explicitly so the history of a budget spent as successive
    # bounded envelopes stays auditable rather than appearing as one envelope
    # whose material silently changed.
    "envelope_rotated",
})


# ---------------------------------------------------------------------------
# Campaign state machine
# ---------------------------------------------------------------------------


class CampaignState(str, Enum):
    """Every state a campaign may occupy.  Derived, never stored."""

    # The linear research loop.
    DISCOVERED = "discovered"
    INSPECTED = "inspected"
    TARGET_SELECTED = "target_selected"
    PLAN_READY = "plan_ready"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    AWAITING_AUTHORIZATION = "awaiting_authorization"
    AUTHORIZED = "authorized"
    READY_TO_EXECUTE = "ready_to_execute"
    EXECUTING = "executing"
    EVIDENCE_RETAINED = "evidence_retained"
    ASSESSED = "assessed"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"
    RESEARCH_PLANNED = "research_planned"

    # Terminal / blocking states.
    BLOCKED = "blocked"
    EXPIRED = "expired"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CLOSED = "closed"
    FAILED_CLOSED = "failed_closed"


_LINEAR: Tuple[CampaignState, ...] = (
    CampaignState.DISCOVERED, CampaignState.INSPECTED,
    CampaignState.TARGET_SELECTED, CampaignState.PLAN_READY,
    CampaignState.AWAITING_APPROVAL, CampaignState.APPROVED,
    CampaignState.AWAITING_AUTHORIZATION, CampaignState.AUTHORIZED,
    CampaignState.READY_TO_EXECUTE, CampaignState.EXECUTING,
    CampaignState.EVIDENCE_RETAINED, CampaignState.ASSESSED,
    CampaignState.NEEDS_MORE_EVIDENCE, CampaignState.RESEARCH_PLANNED,
)

_TERMINAL: FrozenSet[CampaignState] = frozenset({
    CampaignState.CLOSED, CampaignState.FAILED_CLOSED,
})

#: Explicit, exhaustive transition table.  A transition not listed here is a
#: refusal, never a silent downgrade.  ``RESEARCH_PLANNED`` loops back into
#: ``AWAITING_APPROVAL`` because a replan produces a new approval requirement.
_TRANSITIONS: Dict[CampaignState, FrozenSet[CampaignState]] = {
    CampaignState.DISCOVERED: frozenset({CampaignState.INSPECTED,
                                         CampaignState.BLOCKED,
                                         CampaignState.CLOSED,
                                         CampaignState.FAILED_CLOSED}),
    CampaignState.INSPECTED: frozenset({CampaignState.TARGET_SELECTED,
                                        CampaignState.BLOCKED,
                                        CampaignState.CLOSED,
                                        CampaignState.FAILED_CLOSED}),
    CampaignState.TARGET_SELECTED: frozenset({CampaignState.PLAN_READY,
                                              CampaignState.BLOCKED,
                                              CampaignState.CLOSED,
                                              CampaignState.FAILED_CLOSED}),
    CampaignState.PLAN_READY: frozenset({CampaignState.AWAITING_APPROVAL,
                                         CampaignState.BLOCKED,
                                         CampaignState.CLOSED,
                                         CampaignState.FAILED_CLOSED}),
    CampaignState.AWAITING_APPROVAL: frozenset({CampaignState.APPROVED,
                                                CampaignState.BLOCKED,
                                                CampaignState.CLOSED,
                                                CampaignState.FAILED_CLOSED}),
    CampaignState.APPROVED: frozenset({CampaignState.AWAITING_AUTHORIZATION,
                                       CampaignState.BLOCKED,
                                       CampaignState.CLOSED,
                                       CampaignState.FAILED_CLOSED}),
    CampaignState.AWAITING_AUTHORIZATION: frozenset({CampaignState.AUTHORIZED,
                                                     CampaignState.EXPIRED,
                                                     CampaignState.BLOCKED,
                                                     CampaignState.CLOSED,
                                                     CampaignState.FAILED_CLOSED}),
    CampaignState.AUTHORIZED: frozenset({CampaignState.READY_TO_EXECUTE,
                                         CampaignState.EXPIRED,
                                         CampaignState.BUDGET_EXHAUSTED,
                                         CampaignState.BLOCKED,
                                         CampaignState.CLOSED,
                                         CampaignState.FAILED_CLOSED}),
    CampaignState.READY_TO_EXECUTE: frozenset({CampaignState.EXECUTING,
                                               CampaignState.EXPIRED,
                                               CampaignState.BUDGET_EXHAUSTED,
                                               CampaignState.BLOCKED,
                                               CampaignState.CLOSED,
                                               CampaignState.FAILED_CLOSED}),
    CampaignState.EXECUTING: frozenset({CampaignState.EVIDENCE_RETAINED,
                                        CampaignState.BUDGET_EXHAUSTED,
                                        CampaignState.FAILED_CLOSED}),
    CampaignState.EVIDENCE_RETAINED: frozenset({CampaignState.ASSESSED,
                                                CampaignState.FAILED_CLOSED}),
    CampaignState.ASSESSED: frozenset({CampaignState.NEEDS_MORE_EVIDENCE,
                                       CampaignState.CLOSED,
                                       CampaignState.FAILED_CLOSED}),
    CampaignState.NEEDS_MORE_EVIDENCE: frozenset({CampaignState.RESEARCH_PLANNED,
                                                  CampaignState.CLOSED,
                                                  CampaignState.FAILED_CLOSED}),
    CampaignState.RESEARCH_PLANNED: frozenset({CampaignState.AWAITING_APPROVAL,
                                               CampaignState.CLOSED,
                                               CampaignState.FAILED_CLOSED}),
    # Blocking states are recoverable (the operator resolves the blocker) or
    # terminal.  Only the non-terminal ones may leave.
    CampaignState.BLOCKED: frozenset({CampaignState.INSPECTED,
                                      CampaignState.TARGET_SELECTED,
                                      CampaignState.PLAN_READY,
                                      CampaignState.AWAITING_APPROVAL,
                                      CampaignState.AWAITING_AUTHORIZATION,
                                      CampaignState.CLOSED,
                                      CampaignState.FAILED_CLOSED}),
    CampaignState.EXPIRED: frozenset({CampaignState.AWAITING_AUTHORIZATION,
                                      CampaignState.CLOSED,
                                      CampaignState.FAILED_CLOSED}),
    CampaignState.BUDGET_EXHAUSTED: frozenset({CampaignState.CLOSED,
                                               CampaignState.FAILED_CLOSED}),
    CampaignState.CLOSED: frozenset(),
    CampaignState.FAILED_CLOSED: frozenset(),
}


class CampaignStateError(ValueError):
    """An invalid or unachievable campaign state transition."""

    def __init__(self, current: CampaignState, wanted: CampaignState,
                 reason: str = "") -> None:
        super().__init__("campaign state %s may not move to %s%s"
                         % (current.value, wanted.value,
                            ": " + reason if reason else ""))
        self.current = current
        self.wanted = wanted
        self.reason = reason


def transition_allowed(current: CampaignState, wanted: CampaignState) -> bool:
    """True only when the state machine permits this exact move."""
    if not isinstance(current, CampaignState) or not isinstance(wanted, CampaignState):
        return False
    return wanted in _TRANSITIONS.get(current, frozenset())


def assert_transition(current: CampaignState, wanted: CampaignState,
                      reason: str = "") -> None:
    """Fail closed when the move is not in the transition table."""
    if not transition_allowed(current, wanted):
        raise CampaignStateError(current, wanted, reason)


def is_terminal(state: CampaignState) -> bool:
    """CLOSED and FAILED_CLOSED accept no further transition."""
    return state in _TERMINAL


# ---------------------------------------------------------------------------
# Append-only, hash-chained ledger
# ---------------------------------------------------------------------------


class LedgerError(ValueError):
    """A ledger integrity failure.  Never repaired, always surfaced."""


@dataclass(frozen=True)
class CampaignEvent:
    """One immutable fact in a campaign's timeline."""

    event_id: str
    sequence: int
    prev_digest: str
    kind: str
    recorded_epoch: int
    detail: Mapping[str, object]
    fingerprint: str

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "sequence": self.sequence,
            "prev_digest": self.prev_digest,
            "kind": self.kind,
            "recorded_epoch": self.recorded_epoch,
            "detail": dict(self.detail),
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "CampaignEvent":
        try:
            return cls(
                event_id=str(payload["event_id"]),
                sequence=int(payload["sequence"]),
                prev_digest=str(payload["prev_digest"]),
                kind=str(payload["kind"]),
                recorded_epoch=int(payload["recorded_epoch"]),
                detail=dict(payload.get("detail", {})),
                fingerprint=str(payload["fingerprint"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerError("malformed ledger event: " + str(exc)) from exc


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def _event_fingerprint(prev_digest: str, sequence: int, kind: str,
                       recorded_epoch: int, detail: Mapping[str, object]) -> str:
    material = {"prev_digest": prev_digest, "sequence": sequence, "kind": kind,
                "recorded_epoch": recorded_epoch, "detail": dict(detail)}
    return "ev-" + sha256(_canonical(material)).hexdigest()[:16]


class CampaignLedger:
    """A tamper-detectable append-only timeline for exactly one campaign.

    Every event's fingerprint chains to the previous event's fingerprint, so a
    modification, deletion or insertion anywhere in the middle breaks the
    chain from that point on.  A broken chain is a hard failure: the campaign
    becomes ``FAILED_CLOSED`` and no event is rewritten to hide it.
    """

    def __init__(self, root_dir: str | Path, campaign_id: str) -> None:
        from agent.campaign_identity import campaign_child_path
        try:
            self._path = campaign_child_path(
                Path(root_dir), campaign_id, "events.jsonl")
        except ValueError as exc:
            raise LedgerError("malformed campaign id") from exc
        self._root = Path(root_dir)
        self._campaign_id = campaign_id

    @property
    def path(self) -> Path:
        return self._path

    def _genesis_digest(self, campaign_fingerprint: str) -> str:
        return sha256(("genesis|" + campaign_fingerprint).encode("utf-8")).hexdigest()

    def append(self, *, kind: str, recorded_epoch: int,
               detail: Optional[Mapping[str, object]] = None,
               campaign_fingerprint: str = "") -> CampaignEvent:
        """Append one event.  The chain is verified first, never blindly."""
        if kind not in LEDGER_KINDS:
            raise LedgerError("unknown ledger kind: " + kind)
        events = self.replay()
        prev_digest = events[-1].fingerprint if events else \
            self._genesis_digest(campaign_fingerprint)
        sequence = (events[-1].sequence + 1) if events else 1
        event = CampaignEvent(
            event_id="evt-%s-%06d" % (self._campaign_id[:16] or "anon", sequence),
            sequence=sequence,
            prev_digest=prev_digest,
            kind=kind,
            recorded_epoch=recorded_epoch,
            detail=dict(detail or {}),
            fingerprint="",
        )
        fingerprint = _event_fingerprint(prev_digest, sequence, kind,
                                        recorded_epoch, event.detail)
        object.__setattr__(event, "fingerprint", fingerprint)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event.to_dict(), sort_keys=True,
                          separators=(",", ":")) + "\n"
        with open(self._path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
            import os
            os.fsync(handle.fileno())
        return event

    def replay(self) -> Tuple[CampaignEvent, ...]:
        """Replay and verify the whole chain.  Raises on any tamper."""
        if not self._path.is_file():
            return ()
        events: List[CampaignEvent] = []
        expected_prev: Optional[str] = None
        with open(self._path, "r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise LedgerError("unreadable ledger line %d" % line_number) from exc
                event = CampaignEvent.from_dict(payload)
                if event.sequence != len(events) + 1:
                    raise LedgerError(
                        "ledger sequence is not contiguous at line %d" % line_number)
                if expected_prev is not None and event.prev_digest != expected_prev:
                    raise LedgerError(
                        "ledger chain broken at line %d: the event was inserted, "
                        "removed or rewritten after it was recorded" % line_number)
                recomputed = _event_fingerprint(event.prev_digest, event.sequence,
                                                event.kind, event.recorded_epoch,
                                                event.detail)
                if event.fingerprint != recomputed:
                    raise LedgerError("ledger event %d was altered after recording"
                                      % line_number)
                events.append(event)
                expected_prev = event.fingerprint
        return tuple(events)

    def has_kind(self, kind: str) -> bool:
        return any(e.kind == kind for e in self.replay())


# ---------------------------------------------------------------------------
# Campaign record (the registry entry)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CampaignRecord:
    """One campaign's identity and operator-facing bookmarks.

    Security fields (budget, envelope contents, approval decisions) are NOT
    stored here -- they live in the session and the envelope, which remain
    authoritative.  This record only carries identity, routing and the
    operator's out-of-band approval reference.
    """

    campaign_id: str
    program_id: str
    capability_id: str
    objective: str
    scope_fingerprint: str
    snapshot_id: str
    campaign_fingerprint: str
    created_epoch: int
    updated_epoch: int
    paused: bool = False
    approval_reference: str = ""
    envelope_id: str = ""
    selected_target: str = ""
    record_schema_version: str = RECORD_SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": RECORD_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "program_id": self.program_id,
            "capability_id": self.capability_id,
            "objective": self.objective,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "campaign_fingerprint": self.campaign_fingerprint,
            "created_epoch": self.created_epoch,
            "updated_epoch": self.updated_epoch,
            "paused": self.paused,
            "approval_reference": self.approval_reference,
            "envelope_id": self.envelope_id,
            "selected_target": self.selected_target,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "CampaignRecord":
        if str(payload.get("schema_version", "")) != RECORD_SCHEMA_VERSION:
            raise LedgerError("campaign record schema mismatch")
        try:
            return cls(
                campaign_id=str(payload["campaign_id"]),
                program_id=str(payload["program_id"]),
                capability_id=str(payload["capability_id"]),
                objective=str(payload["objective"]),
                scope_fingerprint=str(payload.get("scope_fingerprint", "")),
                snapshot_id=str(payload.get("snapshot_id", "")),
                campaign_fingerprint=str(payload["campaign_fingerprint"]),
                created_epoch=int(payload["created_epoch"]),
                updated_epoch=int(payload["updated_epoch"]),
                paused=bool(payload.get("paused", False)),
                approval_reference=str(payload.get("approval_reference", "")),
                envelope_id=str(payload.get("envelope_id", "")),
                selected_target=str(payload.get("selected_target", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerError("malformed campaign record: " + str(exc)) from exc


class CampaignRegistry:
    """Atomic persistence for campaign records, one file per campaign."""

    def __init__(self, root_dir: str | Path) -> None:
        self._root = Path(root_dir)

    def path_for(self, campaign_id: str) -> Path:
        from agent.campaign_identity import campaign_child_path
        try:
            return campaign_child_path(
                self._root, campaign_id, "record.json")
        except ValueError as exc:
            raise LedgerError("malformed campaign id") from exc

    def list_ids(self) -> Tuple[str, ...]:
        if not self._root.is_dir():
            return ()
        ids = sorted(p.parent.name for p in self._root.glob("*/record.json"))
        return tuple(ids)

    def load(self, campaign_id: str) -> Optional[CampaignRecord]:
        path = self.path_for(campaign_id)
        if not path.is_file():
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            # Corrupt state is surfaced, never guessed at or repaired.
            raise LedgerError("campaign record is unreadable: " + str(path)) from exc
        record = CampaignRecord.from_dict(payload)
        if record.campaign_id != campaign_id:
            raise LedgerError(
                "campaign record identity does not match its path: requested %s, found %s"
                % (campaign_id, record.campaign_id))
        return record

    def save(self, record: CampaignRecord) -> Path:
        """Atomic write via temp + fsync + replace.  Never a silent overwrite
        of a record whose identity changed."""
        import os
        import tempfile
        existing = self.load(record.campaign_id)
        if existing is not None and existing.campaign_fingerprint \
                != record.campaign_fingerprint:
            raise LedgerError("campaign fingerprint is immutable: refusing to "
                              "rewrite " + record.campaign_id)
        path = self.path_for(record.campaign_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(record.to_dict(), sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                            prefix=".record-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return path


# ---------------------------------------------------------------------------
# Derived state and readiness
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DerivedState:
    """The campaign's state plus the exact facts it was derived from."""

    state: CampaignState
    autonomy_level: str
    evidence: Tuple[str, ...]
    next_actions: Tuple[str, ...]
    blocker: str

    def to_dict(self) -> dict:
        return {
            "state": self.state.value,
            "autonomy_level": self.autonomy_level,
            "evidence": list(self.evidence),
            "next_actions": list(self.next_actions),
            "blocker": self.blocker,
        }


@dataclass(frozen=True)
class ReadinessCheck:
    """One readiness dimension.  UNKNOWN is never promoted to PASS."""

    name: str
    result: str   # "PASS" | "FAIL" | "UNKNOWN"
    reason: str

    def to_dict(self) -> dict:
        return {"name": self.name, "result": self.result, "reason": self.reason}


_READINESS_NAMES: Tuple[str, ...] = (
    "TARGET_SCOPE_VALID", "TARGET_EVIDENCE_AVAILABLE", "SEMANTICS_AVAILABLE",
    "APPROVAL_AVAILABLE", "AUTHORIZATION_AVAILABLE", "BUDGET_AVAILABLE",
    "SAFETY_POLICY_VALID", "EXECUTION_ROUTE_AVAILABLE",
)


def _envelope_of(session: Optional[CampaignSession]
                 ) -> Optional[CampaignAuthorizationEnvelope]:
    if session is None or not session.envelope:
        return None
    try:
        return CampaignAuthorizationEnvelope.from_dict(session.envelope)
    except EnvelopeError:
        # An envelope that no longer validates is treated as absent; the
        # derived state then reports the missing authorization honestly.
        return None


def derive_state(record: Optional[CampaignRecord],
                 session: Optional[CampaignSession],
                 events: Tuple[CampaignEvent, ...] = (),
                 current_epoch: Optional[int] = None
                 ) -> DerivedState:
    """Derive the campaign state from persisted facts.  Pure function.

    No argument is trusted: a missing or malformed record or session lands in
    ``FAILED_CLOSED`` rather than a permissive default.  The derivation never
    consults a GUI, a cache or an AI statement.
    """
    if record is None:
        return DerivedState(
            CampaignState.FAILED_CLOSED, CampaignAutonomyLevel.OBSERVE.value,
            ("no campaign record exists",), ("create the campaign",),
            "no campaign record")
    if session is None:
        return DerivedState(
            CampaignState.FAILED_CLOSED, CampaignAutonomyLevel.OBSERVE.value,
            ("no campaign session exists",),
            ("start the campaign",),
            "no campaign session")

    envelope = _envelope_of(session)
    now = current_epoch if current_epoch is not None else 0
    facts: List[str] = []
    blocker = ""
    next_actions: List[str] = []

    # A recorded closure is terminal and beats every other condition.
    if any(e.kind == "closed" for e in events):
        facts.append("campaign closed by operator decision")
        blocker = "closed"
        next_actions = ["export the audit for the record"]
        return DerivedState(CampaignState.CLOSED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    # -- terminal / blocking conditions are evaluated first -------------
    if record.paused:
        facts.append("operator paused the campaign")
        blocker = "paused_by_operator"
        next_actions = ["resume the campaign with 'bbh campaign resume'"]
        return DerivedState(CampaignState.BLOCKED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    # Evidence already acquired but not yet recorded outranks the terminal
    # budget and expiry conditions below.  The observation already exists in
    # the retention store; reporting the campaign as merely "out of budget"
    # here would direct the operator to close it and strand that evidence
    # permanently.  Recording it is still possible and required, so the
    # campaign reports the outstanding retention instead of a terminal
    # condition.  This branch must be evaluated *before* budget exhaustion:
    # spending the whole budget is the normal end state of a completed
    # operation, and a campaign that did so could otherwise never reach
    # EVIDENCE_RETAINED.
    if session.requests_consumed > 0 and not session.evidence:
        facts.append("%d request(s) executed, evidence not yet retained"
                     % session.requests_consumed)
        if envelope is not None and envelope.remaining_budget() <= 0:
            facts.append("envelope budget exhausted: %d of %d consumed"
                         % (envelope.requests_consumed,
                            envelope.max_total_requests))
        next_actions = ["retain the evidence and reassess"]
        return DerivedState(CampaignState.EXECUTING, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    if envelope is not None and now >= envelope.expiration_epoch:
        facts.append("envelope expired at epoch %d (now %d)"
                     % (envelope.expiration_epoch, now))
        blocker = "envelope_expired"
        next_actions = ["request a new independent authorization envelope"]
        return DerivedState(CampaignState.EXPIRED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    if envelope is not None and envelope.remaining_budget() <= 0:
        facts.append("envelope budget exhausted: %d of %d consumed"
                     % (envelope.requests_consumed, envelope.max_total_requests))
        # The budget is spent, but the campaign may still hold retained
        # evidence.  That fact is reported alongside the terminal condition so
        # an operator reading only this state can see what was obtained.
        if session.evidence:
            facts.append("%d evidence reference(s) retained"
                         % len(session.evidence))
        blocker = "budget_exhausted"
        next_actions = ["close the campaign or request a separately "
                        "authorized continuation"]
        return DerivedState(CampaignState.BUDGET_EXHAUSTED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    if session.stop_reason and envelope is None:
        facts.append("campaign stopped: " + session.stop_reason)
        blocker = session.stop_reason
        next_actions = ["resolve the stopping condition, then re-run selection"]
        return DerivedState(CampaignState.BLOCKED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    # -- the linear research loop ---------------------------------------
    if not session.target_candidates:
        facts.append("no targets discovered yet")
        next_actions = ["run 'bbh campaign discover <id>'"]
        return DerivedState(CampaignState.DISCOVERED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    if session.selection is None:
        facts.append("%d target candidate(s) ranked, none selected"
                     % len(session.target_candidates))
        blocker = "no_authorization_envelope" if not record.envelope_id else \
            "selection_not_performed"
        next_actions = ["rank targets with 'bbh campaign targets <id>'",
                        "supply an authorization envelope to select within"]
        return DerivedState(CampaignState.INSPECTED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    selected = session.selection.get("selected")
    selected_url = str(selected.get("target_url", "")) if selected else ""

    if not selected or not selected_url:
        # A selection record exists but no target survived the deterministic
        # rule: the campaign must not claim a target it does not have.
        facts.append("the deterministic selection rule refused every "
                     "candidate")
        blocker = "selection_refused"
        next_actions = ["inspect the stopping conditions with "
                        "'bbh campaign targets <id>'",
                        "supply an authorization envelope, then re-select"]
        return DerivedState(CampaignState.INSPECTED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    if session.approval_request is None:
        facts.append("target selected: %s" % selected_url)
        next_actions = ["build the plan with 'bbh campaign plan <id>'"]
        return DerivedState(CampaignState.TARGET_SELECTED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    if not record.approval_reference:
        facts.append("approval request prepared for %s" % selected_url)
        facts.append("no human approval has been recorded for this operation")
        blocker = "approval_not_recorded"
        next_actions = ["record the human approval out of band",
                        "supply the approval reference to the campaign"]
        return DerivedState(CampaignState.AWAITING_APPROVAL, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    facts.append("approval recorded: %s" % record.approval_reference)

    if envelope is None:
        facts.append("no authorization envelope received")
        blocker = "authorization_envelope_missing"
        next_actions = ["issue an envelope outside the engine and supply it"]
        return DerivedState(CampaignState.AWAITING_AUTHORIZATION, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    facts.append("envelope received: %s" % envelope.envelope_id)

    # An envelope is *usable* only when it covers the selected target, is
    # unexpired and still carries budget.  This is a read-only view; the live
    # 12-check validation still runs at execution time.
    ready = (envelope.covers_target(selected_url)
             and now < envelope.expiration_epoch
             and envelope.remaining_budget() >= 1)
    if not ready:
        facts.append("envelope does not cover the selected target "
                     "or carries no remaining budget")
        blocker = "envelope_not_applicable"
        next_actions = ["re-select within the envelope, or issue an envelope "
                        "that names the selected target"]
        return DerivedState(CampaignState.AUTHORIZED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    facts.append("envelope covers the selected target with %d request(s) "
                 "remaining" % envelope.remaining_budget())

    if session.evidence:
        facts.append("%d evidence reference(s) retained"
                     % len(session.evidence))
        if session.research_requirements:
            facts.append("%d unresolved research requirement(s): %s"
                         % (len(session.research_requirements),
                            ", ".join(session.research_requirements)))
            blocker = "needs_more_evidence"
            next_actions = ["replan around the open requirements"]
            return DerivedState(CampaignState.NEEDS_MORE_EVIDENCE,
                                session.autonomy_level, tuple(facts),
                                tuple(next_actions), blocker)
        next_actions = ["assess the retained evidence"]
        return DerivedState(CampaignState.EVIDENCE_RETAINED, session.autonomy_level,
                            tuple(facts), tuple(next_actions), blocker)

    next_actions = ["execute one authorized observation"]
    return DerivedState(CampaignState.READY_TO_EXECUTE, session.autonomy_level,
                        tuple(facts), tuple(next_actions), blocker)


def compute_readiness(record: Optional[CampaignRecord],
                      session: Optional[CampaignSession],
                      live_runner_available: bool = False,
                      current_epoch: Optional[int] = None
                      ) -> Tuple[ReadinessCheck, ...]:
    """Eight deterministic readiness checks.  UNKNOWN never becomes PASS."""
    checks: List[ReadinessCheck] = []
    envelope = _envelope_of(session)
    now = current_epoch if current_epoch is not None else 0
    selected = None
    if session is not None and session.selection:
        selected = session.selection.get("selected")

    def add(name: str, ok: Optional[bool], reason: str) -> None:
        result = "PASS" if ok else ("FAIL" if ok is False else "UNKNOWN")
        checks.append(ReadinessCheck(name, result, reason))

    # 1. Target scope validity requires a positive scope match on record.
    if selected is None:
        add("TARGET_SCOPE_VALID", None, "no target has been selected")
    else:
        match = str(selected.get("authorization_result", ""))
        add("TARGET_SCOPE_VALID", match == "authorized",
            "scope match kind recorded as %r" % match)

    # 2. Evidence availability is a count of retained observations.
    if session is None:
        add("TARGET_EVIDENCE_AVAILABLE", None, "no session")
    else:
        count = sum(1 for _ in session.evidence)
        add("TARGET_EVIDENCE_AVAILABLE", count > 0,
            "%d retained evidence reference(s)" % count)

    # 3. Semantic availability: trusted semantic artifacts on record.
    if session is None:
        add("SEMANTICS_AVAILABLE", None, "no session")
    else:
        n = len(session.semantic_artifacts)
        add("SEMANTICS_AVAILABLE", n > 0,
            "%d trusted semantic artifact(s); %d unresolved requirement(s)"
            % (n, len(session.research_requirements)))

    # 4. Approval availability: the operator's recorded reference.
    add("APPROVAL_AVAILABLE", bool(record and record.approval_reference),
        "approval reference %s"
        % (record.approval_reference if record else "none"))

    # 5. Authorization availability: a validated envelope in hand.
    if envelope is None:
        add("AUTHORIZATION_AVAILABLE", False,
            "no authorization envelope received")
    else:
        add("AUTHORIZATION_AVAILABLE", now < envelope.expiration_epoch,
            "envelope %s, %d of %d request(s) consumed, expires epoch %d"
            % (envelope.envelope_id, envelope.requests_consumed,
               envelope.max_total_requests, envelope.expiration_epoch))

    # 6. Budget.
    if envelope is None:
        add("BUDGET_AVAILABLE", False, "no envelope to carry a budget")
    else:
        add("BUDGET_AVAILABLE", envelope.remaining_budget() >= 1,
            "%d request(s) remaining" % envelope.remaining_budget())

    # 7. Safety policy: an envelope with no policy is closed, not permissive.
    if envelope is None:
        add("SAFETY_POLICY_VALID", False, "no envelope declares a safety policy")
    else:
        add("SAFETY_POLICY_VALID", len(envelope.safety_policy) > 0,
            "safety policy: %s" % ", ".join(sorted(envelope.safety_policy)))

    # 8. Execution route: the Phase 31 LiveValidationRunner.
    add("EXECUTION_ROUTE_AVAILABLE", live_runner_available,
        "Phase 31 LiveValidationRunner %s"
        % ("supplied" if live_runner_available else "not supplied"))

    return tuple(checks)


# ---------------------------------------------------------------------------
# The manager
# ---------------------------------------------------------------------------


class CampaignIsolationError(ValueError):
    """A reference belonged to a different campaign or program."""


class CampaignNotFoundError(ValueError):
    """No campaign with that id exists on disk."""


@dataclass(frozen=True)
class GateResult:
    """One of the sixteen pre-execution gates."""

    index: int
    name: str
    result: str   # "PASS" | "FAIL"
    reason: str

    def to_dict(self) -> dict:
        return {"index": self.index, "name": self.name,
                "result": self.result, "reason": self.reason}


class CampaignManager:
    """Multi-campaign orchestration above the bounded campaign lifecycle.

    Constructed with the same read-only inputs the coordinator accepts, plus a
    registry directory for the manager's own records.  Every operation
    resolves the campaign from disk first, so a stale in-memory handle can
    never be used to cross into another program's campaign.
    """

    def __init__(self, *, programs_dir: str | Path,
                 observed_links_dir: str | Path,
                 campaigns_dir: str | Path,
                 registry_dir: str | Path,
                 scope_validator: Any,
                 current_epoch: Callable[[], int] | None = None) -> None:
        self._registry = CampaignRegistry(registry_dir)
        self._ledger_root = Path(registry_dir)
        self._coordinator = BoundedCampaignCoordinator(
            programs_dir=programs_dir,
            observed_links_dir=observed_links_dir,
            campaigns_dir=campaigns_dir,
            scope_validator=scope_validator,
            current_epoch=current_epoch,
        )
        self._now = current_epoch or _default_epoch

    @property
    def tree_root(self) -> Path:
        """The data tree this manager persists into (read-only accessor).

        The registry directory is one level below the tree root, so the root
        is where preparation artifacts (for example the proposed-operation
        dossier a GUI may surface) live.  The property reads nothing and
        writes nothing; it exists so a view does not reach into this
        manager's private attributes.
        """
        return self._ledger_root.parent

    # -- helpers ---------------------------------------------------------

    def _now_int(self) -> int:
        return int(self._now())

    def _require_record(self, campaign_id: str) -> CampaignRecord:
        record = self._registry.load(campaign_id)
        if record is None:
            raise CampaignNotFoundError("no campaign with id " + campaign_id)
        return record

    def _ledger(self, campaign_id: str) -> CampaignLedger:
        return CampaignLedger(self._ledger_root, campaign_id)

    def _session(self, campaign_id: str) -> CampaignSession:
        """Load the persisted session, verifying it belongs to this record."""
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        if session.program_id != record.program_id:
            raise CampaignIsolationError(
                "campaign %s belongs to program %s, not %s"
                % (campaign_id, record.program_id, session.program_id))
        return session

    def _replace_record(self, record: CampaignRecord, **overrides: Any
                        ) -> CampaignRecord:
        replaced = {**record.to_dict(), **overrides,
                    "updated_epoch": self._now_int()}
        updated = CampaignRecord.from_dict(replaced)
        self._registry.save(updated)
        return updated

    def _verify_same_campaign(self, record: CampaignRecord, *,
                              program_id: Optional[str] = None,
                              scope_fingerprint: Optional[str] = None,
                              target_url: Optional[str] = None) -> None:
        """Cross-program and cross-campaign references fail closed."""
        if program_id is not None and program_id != record.program_id:
            raise CampaignIsolationError(
                "program %s does not own campaign %s (program %s)"
                % (program_id, record.campaign_id, record.program_id))
        if scope_fingerprint is not None and scope_fingerprint \
                and scope_fingerprint != record.scope_fingerprint:
            raise CampaignIsolationError(
                "scope fingerprint does not match campaign %s"
                % record.campaign_id)
        if target_url is not None and target_url \
                and record.selected_target and target_url != record.selected_target:
            raise CampaignIsolationError(
                "target %s is not this campaign's selected target" % target_url)

    # -- lifecycle -------------------------------------------------------

    def create_campaign(self, *, program_id: str, capability_id: str,
                        objective: str = FIRST_CAMPAIGN_OBJECTIVE,
                        snapshot_id: str = "",
                        operation_identity: str = "") -> CampaignRecord:
        """Register a campaign.  No session, no targets, no authority.

        The program must already be persisted; this manager never creates
        program records and never expands scope.
        """
        program = self._coordinator.load_program(program_id)
        scope_fp = ""
        try:
            discovery = self._coordinator.discover_campaign_targets(program_id)
            scope_fp = discovery.scope_fingerprint
        except Exception:
            # Discovery failure is not fatal at registration time; the
            # campaign simply starts DISCOVERED and the operator is told.
            scope_fp = ""
        now = self._now_int()
        # The campaign id is deterministic in (program, capability, scope
        # fingerprint), so a closed or budget-exhausted campaign for this exact
        # identity is overwritten in place if registration is attempted twice.
        # ``start_campaign`` persists a fresh empty session *before* the registry
        # gets a chance to refuse the immutable fingerprint, which would silently
        # destroy the consumed-budget and bound-envelope audit trail of the
        # closed campaign.  Refuse the collision up front instead.
        existing_id = _deterministic_campaign_id(
            program_id, capability_id, scope_fp, operation_identity)
        if existing_id is not None and self._registry.load(existing_id) is not None:
            raise LedgerError(
                "campaign %s already exists for program %s with capability %s; "
                "a closed or exhausted campaign cannot be re-registered, "
                "reissuing authorization requires a new scope snapshot"
                % (existing_id, program_id, capability_id))
        campaign_fingerprint = _campaign_fingerprint(program_id, capability_id,
                                                     objective, scope_fp, now)
        # The session is created immediately so the campaign is resumable
        # from this point; it carries no envelope and no budget.
        session = self._coordinator.start_campaign(
            program_id=program_id, capability_id=capability_id,
            objective=objective, snapshot_id=snapshot_id,
            operation_identity=operation_identity)
        record = CampaignRecord(
            campaign_id=session.campaign_id,
            program_id=program_id,
            capability_id=capability_id,
            objective=objective,
            scope_fingerprint=scope_fp or session.scope_fingerprint,
            snapshot_id=snapshot_id or session.snapshot_id,
            campaign_fingerprint=campaign_fingerprint,
            created_epoch=now,
            updated_epoch=now,
        )
        self._registry.save(record)
        self._ledger(record.campaign_id).append(
            kind="created", recorded_epoch=now,
            detail={"program_id": program_id, "capability_id": capability_id,
                    "objective": objective,
                    "program_name": getattr(program, "name", "")},
            campaign_fingerprint=campaign_fingerprint)
        return record

    def start_campaign(self, campaign_id: str) -> CampaignRecord:
        """Begin research on a registered campaign (idempotent resume)."""
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        session = self._coordinator.resume_campaign(campaign_id)
        self._ledger(campaign_id).append(
            kind="started", recorded_epoch=self._now_int(),
            detail={"autonomy_level": session.autonomy_level})
        return record

    def resume_campaign(self, campaign_id: str) -> CampaignRecord:
        """Replay a campaign in a fresh process; verifies every chain."""
        record = self._require_record(campaign_id)
        # Both chains are verified by the loaders; a failure raises and the
        # campaign is reported FAILED_CLOSED by the caller.
        self._coordinator.resume_campaign(campaign_id)
        self._ledger(campaign_id).replay()
        return record

    def inspect_campaign(self, campaign_id: str) -> Mapping[str, object]:
        """The read-only campaign view the dashboard renders from."""
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        events = self._ledger(campaign_id).replay()
        derived = derive_state(record, session, events, self._now_int())
        return {
            "schema_version": MANAGER_SCHEMA_VERSION,
            "record": record.to_dict(),
            "session": session.to_dict(),
            "derived_state": derived.to_dict(),
            "timeline_event_count": len(events),
            "readiness": [c.to_dict() for c in
                          compute_readiness(record, session,
                                            current_epoch=self._now_int())],
        }

    def inspect_evidence(self, program_id: str):
        """LEVEL 1: replay retained observed-link evidence (read-only)."""
        return self._coordinator.inspect_evidence(program_id)

    def discover_targets(self, campaign_id: str) -> TargetDiscovery:
        """Enumerate the concrete in-scope targets (offline, read-only)."""
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        discovery = self._coordinator.discover_campaign_targets(record.program_id)
        self._ledger(campaign_id).append(
            kind="discovered", recorded_epoch=self._now_int(),
            detail={"target_count": len(discovery.targets),
                    "rejected_count": len(discovery.rejected),
                    "discovery_id": discovery.discovery_id})
        return discovery

    def rank_targets(self, campaign_id: str) -> TargetSelectionDecision:
        """Rank targets deterministically.  Selects nothing."""
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        decision = self._coordinator.select_campaign_target(
            program_id=record.program_id, capability_id=record.capability_id)
        self._ledger(campaign_id).append(
            kind="inspected", recorded_epoch=self._now_int(),
            detail={"candidate_count": len(decision.candidates),
                    "stopping_conditions": list(decision.stopping_conditions)})
        return decision

    def select_target(self, campaign_id: str,
                      target_url: Optional[str] = None,
                      credential_reference: str = ""
                      ) -> TargetSelectionDecision:
        """Deterministic selection inside the envelope, if one is held.

        ``target_url`` is NOT a free choice: when supplied it must equal the
        deterministic selection, otherwise the request is refused.  A UI may
        not switch targets by manipulating this parameter.

        An envelope may legitimately name more than one exact target (the
        differential pair).  The selector hard-gates out targets already
        executed, so the targets this campaign has already debited budget for
        are supplied as ``prior_completions``; without them the deterministic
        ranker would re-select the first target forever and the second
        authorized target could never be reached.  The completions are read
        from this campaign's own append-only ledger, so they are persisted
        facts, not an in-memory impression, and replay stays one-shot.
        """
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        # A completion is (target, authority), not the target alone.  The
        # differential pair is the SAME target under a DIFFERENT principal, so
        # keying on the target alone refused the second request as a repeat
        # and a cross-user test could never run its second half.
        #
        # The coordinator's ``prior_completions`` is a list of target URLs --
        # that is its contract and it is unchanged.  So the manager filters
        # here: when a credential is named, only executions under THAT
        # authority are prior completions for this request, and the other
        # principals' completions of the same target are not.  When no
        # credential is named the historical target-only behaviour is kept
        # exactly, so an old caller is unaffected.
        executed_pairs = {
            (str(event.detail.get("target_url", "")),
             str(event.detail.get("credential_reference", "")))
            for event in self._ledger(campaign_id).replay()
            if event.kind == "executing"
            and str(event.detail.get("target_url", "")).strip()}
        requested_authority = str(credential_reference or "").strip()
        prior_targets = {
            target for target, authority in executed_pairs
            if not requested_authority or authority == requested_authority}
        completed = tuple(sorted(prior_targets))
        decision = self._coordinator.select_campaign_target(
            program_id=record.program_id, capability_id=record.capability_id)
        self._ledger(campaign_id).append(
            kind="inspected", recorded_epoch=self._now_int(),
            detail={"candidate_count": len(decision.candidates),
                    "stopping_conditions": list(decision.stopping_conditions)})
        return decision

    def select_target(self, campaign_id: str,
                      target_url: Optional[str] = None,
                      credential_reference: str = ""
                      ) -> TargetSelectionDecision:
        """Deterministic selection inside the envelope, if one is held.

        ``target_url`` is NOT a free choice: when supplied it must equal the
        deterministic selection, otherwise the request is refused.  A UI may
        not switch targets by manipulating this parameter.

        An envelope may legitimately name more than one exact target (the
        differential pair).  The selector hard-gates out targets already
        executed, so the targets this campaign has already debited budget for
        are supplied as ``prior_completions``; without them the deterministic
        ranker would re-select the first target forever and the second
        authorized target could never be reached.  The completions are read
        from this campaign's own append-only ledger, so they are persisted
        facts, not an in-memory impression, and replay stays one-shot.
        """
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        # A completion is (target, authority), not the target alone.  The
        # differential pair is the SAME target under a DIFFERENT principal, so
        # keying on the target alone refused the second request as a repeat and
        # a cross-user test could never run its second half.
        #
        # The coordinator's ``prior_completions`` is a list of target URLs --
        # that is its contract and it is unchanged.  So the manager filters
        # here: when a credential is named, only executions under THAT
        # authority count as prior completions for this request, and the other
        # principals' completions of the same target do not.  When no credential
        # is named the historical target-only behaviour is kept exactly, so an
        # existing caller is unaffected.
        executed_pairs = {
            (str(event.detail.get("target_url", "")),
             str(event.detail.get("credential_reference", "")))
            for event in self._ledger(campaign_id).replay()
            if event.kind == "executing"
            and str(event.detail.get("target_url", "")).strip()}
        requested_authority = str(credential_reference or "").strip()
        prior_targets = {
            target for target, authority in executed_pairs
            if not requested_authority or authority == requested_authority}
        decision = self._coordinator.select_campaign_target(
            program_id=record.program_id, capability_id=record.capability_id,
            prior_completions=tuple(sorted(prior_targets)))
        if decision.selected is None:
            self._ledger(campaign_id).append(
                kind="refused", recorded_epoch=self._now_int(),
                detail={"reason": "no deterministic selection is possible",
                        "stopping_conditions":
                            list(decision.stopping_conditions)})
            return decision
        chosen = decision.selected.target_url
        if target_url is not None and target_url != chosen:
            raise CampaignIsolationError(
                "target %r is not the deterministic selection %r; the "
                "selection is not a free choice" % (target_url, chosen))
        self._replace_record(record, selected_target=chosen)
        self._ledger(campaign_id).append(
            kind="selected", recorded_epoch=self._now_int(),
            detail={"target_url": chosen,
                    "selection_rule": decision.selection_rule,
                    "envelope_id": decision.envelope_id})
        return decision

    def build_plan(self, campaign_id: str) -> Mapping[str, object]:
        """Build the offline campaign plan.  Never authorizes anything."""
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        payload = self._coordinator.build_campaign_plan(
            program_id=record.program_id, capability_id=record.capability_id)
        self._ledger(campaign_id).append(
            kind="planned", recorded_epoch=self._now_int(),
            detail={"execution_authorized":
                        bool(payload.get("execution_authorized", False)),
                    "target_count": payload.get("target_count", 0)})
        return payload

    def request_approval(self, campaign_id: str,
                         target_url: Optional[str] = None
                         ) -> Mapping[str, object]:
        """Prepare the exact approval packet.  Records NO decision.

        The capability contract pins the requirements verbatim; deciding them
        is a human act performed outside this engine.
        """
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        session = self._coordinator.resume_campaign(campaign_id)
        target = target_url or record.selected_target or \
            _selection_target(session)
        if not target:
            raise CampaignStateError(derive_state(record, session, (),
                                                 self._now_int()).state,
                                     CampaignState.AWAITING_APPROVAL,
                                     "select a target before requesting approval")
        payload = self._coordinator.request_missing_approval(
            program_id=record.program_id, capability_id=record.capability_id,
            target_url=target)
        self._ledger(campaign_id).append(
            kind="approval_requested", recorded_epoch=self._now_int(),
            detail={"target_url": target,
                    "approval_recorded":
                        bool(payload.get("approval_recorded", False))})
        return payload

    def record_approval_reference(self, campaign_id: str,
                                  approval_reference: str) -> CampaignRecord:
        """Bind the operator's out-of-band approval reference.

        This is NOT an approval mechanism: the reference must name a decision
        the operator already recorded through the existing approval boundary.
        It is stored so the campaign can prove, at execution time, that the
        envelope rests on an approval the operator stands behind.
        """
        record = self._require_record(campaign_id)
        if not approval_reference or not approval_reference.strip():
            raise ValueError("an approval reference is required")
        session = self._coordinator.resume_campaign(campaign_id)
        envelope = _envelope_of(session)
        if envelope is not None and envelope.approval_binding \
                != approval_reference:
            raise CampaignIsolationError(
                "approval reference does not match the envelope's recorded "
                "approval binding; the envelope rests on a different approval")
        updated = self._replace_record(record,
                                       approval_reference=approval_reference)
        self._ledger(campaign_id).append(
            kind="approval_recorded", recorded_epoch=self._now_int(),
            detail={"approval_reference": approval_reference})
        return updated

    def request_authorization(self, campaign_id: str,
                              anchored_pattern: str = "duplicate_parameter",
                              target_url: Optional[str] = None
                              ) -> Mapping[str, object]:
        """Prepare the exact authorization requirement.  Mints nothing."""
        record = self._require_record(campaign_id)
        self._verify_not_terminal(record)
        session = self._coordinator.resume_campaign(campaign_id)
        target = target_url or record.selected_target or \
            _selection_target(session)
        if not target:
            raise CampaignStateError(
                derive_state(record, session, (), self._now_int()).state,
                CampaignState.AWAITING_AUTHORIZATION,
                "select a target before requesting authorization")
        payload = self._coordinator.request_missing_authorization(
            program_id=record.program_id, capability_id=record.capability_id,
            target_url=target, anchored_pattern=anchored_pattern)
        self._ledger(campaign_id).append(
            kind="authorization_requested", recorded_epoch=self._now_int(),
            detail={"target_url": target,
                    "expiration_required":
                        bool(payload.get("expiration_required", False)),
                    "authorization_recorded":
                        bool(payload.get("authorization_recorded", False))})
        return payload

    def receive_envelope(self, campaign_id: str,
                         envelope: CampaignAuthorizationEnvelope,
                         approval_reference: str = "") -> CampaignRecord:
        """Accept an envelope issued elsewhere.  Never create one.

        Isolation is enforced first: an envelope naming another program or
        scope is refused before the coordinator sees it.
        """
        record = self._require_record(campaign_id)
        if not isinstance(envelope, CampaignAuthorizationEnvelope):
            raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                                "an envelope must be issued by the "
                                "authorization authority")
        if envelope.program_id != record.program_id:
            raise CampaignIsolationError(
                "envelope program %s does not own campaign %s (program %s)"
                % (envelope.program_id, campaign_id, record.program_id))
        if record.scope_fingerprint and \
                envelope.scope_fingerprint != record.scope_fingerprint:
            raise CampaignIsolationError(
                "envelope scope does not match campaign %s" % campaign_id)
        if approval_reference:
            if envelope.approval_binding != approval_reference:
                raise CampaignIsolationError(
                    "the envelope does not rest on the supplied approval")
            record = self.record_approval_reference(campaign_id,
                                                    approval_reference)
        elif record.approval_reference and \
                envelope.approval_binding != record.approval_reference:
            raise CampaignIsolationError(
                "the envelope rests on an approval this campaign did not record")
        # Persist the envelope through the coordinator's own session store.
        self._coordinator.resume_campaign(campaign_id)
        previous_envelope_id = record.envelope_id or ""
        previous_consumed = int(getattr(record, "requests_consumed", 0) or 0)
        previous_fingerprint = ""
        previous_env = {}
        try:
            prior_doc = self._coordinator.resume_campaign(campaign_id)
            previous_env = dict(getattr(prior_doc, "envelope", None) or {})
            previous_consumed = int(previous_env.get("requests_consumed", 0) or 0)
            previous_fingerprint = str(previous_env.get("fingerprint") or "")
        except Exception:
            previous_env = {}
        self._coordinator.bind_envelope(envelope)
        updated = self._replace_record(record,
                                       envelope_id=envelope.envelope_id)
        # Successive bounded envelopes for one campaign share an envelope_id
        # (it hashes identity only), and ``requests_consumed`` is volatile, so
        # a ROTATION is detected by a change in AUTHORIZATION material.
        _VOLATILE = ("fingerprint", "requests_consumed")
        incoming = envelope.to_dict()
        authorization_changed = any(
            key not in _VOLATILE and previous_env.get(key) != value
            for key, value in incoming.items())
        if previous_envelope_id and authorization_changed:
            self._ledger(campaign_id).append(
                kind="envelope_rotated", recorded_epoch=self._now_int(),
                detail={"exhausted_envelope_id": previous_envelope_id,
                        "exhausted_fingerprint": previous_fingerprint,
                        "requests_consumed": previous_consumed,
                        "incoming_envelope_id": envelope.envelope_id,
                        "incoming_fingerprint": envelope.fingerprint,
                        "max_total_requests": envelope.max_total_requests,
                        "authorized_targets":
                            sorted(envelope.authorized_targets)})
        self._ledger(campaign_id).append(
            kind="envelope_received", recorded_epoch=self._now_int(),
            detail={"envelope_id": envelope.envelope_id,
                    "max_total_requests": envelope.max_total_requests,
                    "expiration_epoch": envelope.expiration_epoch,
                    "authorized_targets": sorted(envelope.authorized_targets)})
        return updated

    def validate_envelope(self, campaign_id: str, *, target_url: str,
                          method: str = "GET", request_count: int = 1
                          ) -> None:
        """The single envelope boundary check, delegated unchanged."""
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        envelope = _envelope_of(session)
        if envelope is None:
            raise EnvelopeError(EnvelopeRefusal.NOT_ISSUED.value,
                                "no authorization envelope has been received")
        self._verify_same_campaign(record, program_id=envelope.program_id,
                                   scope_fingerprint=envelope.scope_fingerprint,
                                   target_url=target_url)
        capability = self._coordinator._require_capability(record.capability_id)
        self._coordinator.validate_campaign_envelope(
            program_id=envelope.program_id,
            scope_fingerprint=envelope.scope_fingerprint,
            snapshot_id=envelope.snapshot_id,
            target_url=target_url,
            capability_id=record.capability_id,
            method=method,
            request_count=request_count,
            credential_policy=capability.credential_policy.value,
            redirect_policy=capability.redirect_policy.value,
            safety_restrictions=capability.forbidden,
        )
        self._ledger(campaign_id).append(
            kind="envelope_validated", recorded_epoch=self._now_int(),
            detail={"target_url": target_url, "method": method,
                    "request_count": request_count})

    # -- the sixteen execution gates -------------------------------------

    def _run_gates(self, campaign_id: str, *, target_url: str,
                   method: str, request_count: int,
                   live_runner: Any) -> Tuple[GateResult, ...]:
        """All sixteen checks.  The first FAIL ends the sequence."""
        record = self._require_record(campaign_id)
        gates: List[GateResult] = []

        def gate(name: str, ok: bool, reason: str) -> bool:
            gates.append(GateResult(len(gates) + 1, name,
                                    "PASS" if ok else "FAIL", reason))
            return ok

        # 1. Load the campaign.
        if not gate("campaign_loaded", True, "record and session present"):
            return tuple(gates)
        session = self._coordinator.resume_campaign(campaign_id)

        # 2. Verify integrity: the session replay token and the ledger chain.
        try:
            token_ok = session.replay_token == session.replay_fingerprint()
            self._ledger(campaign_id).replay()
            chain_ok = True
            chain_reason = "session replay token verifies; ledger chain intact"
        except Exception as exc:
            token_ok = chain_ok = False
            chain_reason = "integrity check refused: " + str(exc)
        if not gate("integrity_verified", token_ok and chain_ok, chain_reason):
            return tuple(gates)

        # 3-6. Program, scope, snapshot and target belong to this campaign.
        if not gate("program_verified",
                    session.program_id == record.program_id,
                    "session program %s vs record program %s"
                    % (session.program_id, record.program_id)):
            return tuple(gates)
        if not gate("scope_verified",
                    not record.scope_fingerprint
                    or session.scope_fingerprint == record.scope_fingerprint,
                    "scope fingerprint matches the campaign record"):
            return tuple(gates)
        if not gate("snapshot_verified",
                    not record.snapshot_id
                    or session.snapshot_id == record.snapshot_id
                    or not session.snapshot_id,
                    "snapshot id %r" % (record.snapshot_id or "(unset)")):
            return tuple(gates)
        selected = session.selection.get("selected") if session.selection else None
        chosen = str(selected.get("target_url", "")) if selected else ""
        if not gate("target_verified",
                    bool(chosen) and (target_url == chosen),
                    "requested %r, campaign selected %r" % (target_url, chosen)):
            return tuple(gates)

        # 7. The capability is registered and is this campaign's capability.
        try:
            capability = self._coordinator._require_capability(record.capability_id)
            cap_ok = record.capability_id in CAPABILITY_NAMES()
        except Exception as exc:
            capability, cap_ok = None, False
        if not gate("capability_verified", cap_ok,
                    "capability %s" % record.capability_id):
            return tuple(gates)

        # 8. Approval: the operator's reference is recorded and matches.
        approval_ok = bool(record.approval_reference)
        if approval_ok and session.approval_request:
            # The approval packet the operator approved must name this exact
            # target.  The comparison binds before the bool: bool(target_url)
            # is always True, so bool(...) == target_url can never hold and
            # the gate would fail for a correctly-matching approval.
            approval_ok = bool(
                session.approval_request.get("target_url", "") == target_url)
        if not gate("approval_verified", approval_ok,
                    "approval reference %s"
                    % (record.approval_reference or "none recorded")):
            return tuple(gates)

        # 9. An authorization envelope is present.
        envelope = _envelope_of(session)
        if not gate("authorization_envelope_verified", envelope is not None,
                    "envelope %s"
                    % (envelope.envelope_id if envelope else "not received")):
            return tuple(gates)

        # 10. The envelope binds this exact operation.
        binding_ok = envelope.covers_target(target_url) \
            and envelope.program_id == record.program_id \
            and record.capability_id in envelope.allowed_capabilities \
            and method in envelope.allowed_methods
        if not gate("envelope_binding_verified", binding_ok,
                    "target %s, method %s" % (target_url, method)):
            return tuple(gates)

        # 11. Expiration.
        now = self._now_int()
        if not gate("expiration_verified", now < envelope.expiration_epoch,
                    "now %d, envelope expires %d"
                    % (now, envelope.expiration_epoch)):
            return tuple(gates)

        # 12. Budget.
        budget_ok = envelope.remaining_budget() >= request_count \
            and request_count <= envelope.per_operation_max_requests
        if not gate("budget_verified", budget_ok,
                    "%d requested, %d remaining, per-operation bound %d"
                    % (request_count, envelope.remaining_budget(),
                       envelope.per_operation_max_requests)):
            return tuple(gates)

        # 13. Safety policy.
        safety_ok = len(envelope.safety_policy) > 0
        if safety_ok and capability is not None:
            # The capability's own prohibitions must not all be things the
            # envelope forbids (that would be a self-conflicting operation).
            forbidden = frozenset(envelope.safety_policy)
            safety_ok = not (forbidden <= frozenset(capability.forbidden))
        if not gate("safety_policy_verified", safety_ok,
                    "safety policy: %s"
                    % (", ".join(sorted(envelope.safety_policy)) or "(none)")):
            return tuple(gates)

        # 14. Replay token still matches after all preceding reads.
        if not gate("replay_token_verified",
                    session.replay_token == session.replay_fingerprint(),
                    "session material matches its stored token"):
            return tuple(gates)

        # 15. The execution route: the caller must present the exact class
        #     this capability declares as its authorized surface.
        route_ok = _is_authorized_execution_surface(
            record.capability_id, live_runner)
        if not gate("execution_route_verified", route_ok,
                    "%s is an authorized execution surface for %s: %s"
                    % (type(live_runner).__name__ if live_runner else "None",
                       record.capability_id,
                       route_ok or "no")):
            return tuple(gates)

        # 16. The campaign is not paused or closed.
        terminal = is_terminal(
            derive_state(record, session, current_epoch=now).state)
        if not gate("campaign_not_blocked", not record.paused and not terminal,
                    "paused=%s, terminal=%s" % (record.paused, terminal)):
            return tuple(gates)

        return tuple(gates)

    def execute(self, campaign_id: str, *, target_url: str,
                method: str = "GET", request_count: int = 1,
                live_runner: Any, credential_reference: str = "") -> Mapping[str, object]:
        """Attempt execution ONLY if every gate permits it.

        This is not "execute if possible".  A single FAIL stops the sequence
        and no request is issued.  The gates re-verify; the coordinator then
        performs its own live envelope validation and debits the budget
        *before* any request reaches the runner.
        """
        record = self._require_record(campaign_id)
        gates = self._run_gates(campaign_id, target_url=target_url, method=method,
                                request_count=request_count,
                                live_runner=live_runner)
        failed = [g for g in gates if g.result == "FAIL"]
        if failed:
            first = failed[0]
            self._ledger(campaign_id).append(
                kind="gate_failed", recorded_epoch=self._now_int(),
                detail={"gate": first.name, "reason": first.reason,
                        "gate_index": first.index,
                        "gates_evaluated": [g.to_dict() for g in gates]})
            refusal = {
                "executed": False,
                "campaign_id": campaign_id,
                "stop_reason": "gate_%d_failed: %s" % (first.index, first.name),
                "detail": first.reason,
                "gates": [g.to_dict() for g in gates],
                "requests_made": 0,
            }
            # Spec section 14: a refused execution names the missing authority
            # and what would satisfy it, instead of requesting one.  No request
            # is made and no authorization is created here or below.
            authority = missing_authority_from_outcome(refusal)
            refusal["missing_authority"] = authority.to_dict() if authority else None
            return refusal

        # The authority is part of what makes this execution the operation it
        # is.  A differential issues the SAME target under a DIFFERENT
        # principal, and recording only the target made the second request
        # look like a repeat of the first -- so a cross-user test could never
        # run its second half.  The one-shot rule keys on both, so the same
        # authority twice is still refused (no budget-wasting repeat) while
        # two authorities on one target are two distinct operations.
        self._ledger(campaign_id).append(
            kind="executing", recorded_epoch=self._now_int(),
            detail={"target_url": target_url, "method": method,
                    "request_count": request_count,
                    "credential_reference": str(credential_reference or "")})
        outcome = self._coordinator.execute_authorized_campaign(
            program_id=record.program_id,
            target_url=target_url,
            capability_id=record.capability_id,
            method=method,
            request_count=request_count,
            live_runner=live_runner,
        )
        return {
            "executed": False,
            "authorized_for_phase31": True,
            "campaign_id": campaign_id,
            "envelope_id": outcome.get("envelope_id"),
            "requests_consumed": outcome.get("requests_consumed", 0),
            "requests_made": 0,
            "note": ("every gate passed; the envelope boundary and budget "
                     "were advanced and persisted.  The live request itself "
                     "is issued by the caller's Phase 31 "
                     "LiveValidationRunner through the existing controlled "
                     "chain; this manager constructs no execution machinery "
                     "and no request was made here.  After the runner's "
                     "trusted retention stage, hand the RetentionOutcome to "
                     "record_retained_evidence so the session records the "
                     "observation."),
            "gates": [g.to_dict() for g in gates],
        }

    # -- operator controls -----------------------------------------------

    def record_phase31_runner_returned(self, campaign_id: str, *,
                                       target_url: str, method: str,
                                       requests_made: int,
                                       runner_status: str) -> None:
        """Record the caller-side runner's return separately from authorization.

        ``executing`` means the gates authorized an attempt.  It does not prove
        the process reached the transport, survived, or retained evidence.
        """
        self._ledger(campaign_id).append(
            kind="phase31_runner_returned", recorded_epoch=self._now_int(),
            detail={"target_url": target_url, "method": method,
                    "requests_made": max(0, int(requests_made)),
                    "runner_status": str(runner_status or "")})

    def record_retained_evidence(self, campaign_id: str, outcome: Any
                                ) -> CampaignSession:
        """Record ONE retained evidence reference.  Never create evidence.

        This is the ``retain_evidence`` action.  After the caller's Phase 31
        chain has executed the authorized request and run the trusted
        retention stage (``LiveEvidenceRetention.retain``), the resulting
        ``RetentionOutcome`` is handed here and a reference to the persisted
        observation is appended to the campaign session.

        Nothing is minted: the coordinator re-verifies that the referenced
        record is really persisted under this campaign's program and scope, so
        no reference can be written for evidence that does not exist, and a
        non-retained outcome is refused leaving the session unchanged.  The
        request budget is never touched by this path; the persisted envelope
        and ``requests_consumed`` are compared before and after as a guard.
        """
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        if session.program_id != record.program_id:
            raise CampaignIsolationError(
                "campaign %s belongs to program %s, not %s"
                % (campaign_id, session.program_id, record.program_id))
        before = (session.requests_consumed, session.max_total_requests,
                  dict(session.envelope) if session.envelope else None)
        updated = self._coordinator.record_retained_evidence(outcome=outcome)
        after = (updated.requests_consumed, updated.max_total_requests,
                 dict(updated.envelope) if updated.envelope else None)
        if before != after:
            # Retaining evidence must never move the budget or the envelope.
            raise CampaignIsolationError(
                "recording evidence changed budget or envelope material for "
                "campaign %s" % campaign_id)
        reference = updated.evidence[-1] if updated.evidence else None
        self._ledger(campaign_id).append(
            kind="evidence_retained", recorded_epoch=self._now_int(),
            detail=dict(reference) if reference else {})
        return updated

    def pause(self, campaign_id: str, reason: str = "") -> CampaignRecord:
        """Operator pause.  Convenience only: it never touches a gate.

        Every security gate still runs in full on the next execution attempt;
        this flag simply makes that attempt stop early with an explicit
        reason.  It grants no authority and revokes none.
        """
        record = self._require_record(campaign_id)
        updated = self._replace_record(record, paused=True)
        self._ledger(campaign_id).append(
            kind="paused", recorded_epoch=self._now_int(),
            detail={"reason": reason or "operator pause"})
        return updated

    def resume(self, campaign_id: str) -> CampaignRecord:
        record = self._require_record(campaign_id)
        if not record.paused:
            return record
        updated = self._replace_record(record, paused=False)
        self._ledger(campaign_id).append(
            kind="resumed", recorded_epoch=self._now_int(), detail={})
        return updated

    def close(self, campaign_id: str, reason: str = "") -> Mapping[str, object]:
        """Record an operator closure.  Terminal; it revokes capability.

        Closing is an operator action, not an engine action: it never widens
        scope, never increases a budget and never creates authority, so it is
        permitted at any autonomy level.  When a validated envelope exists the
        coordinator's own level-4 closeout still produces the payload; without
        one the closure is recorded from the persisted session instead.  Either
        way the closure becomes terminal through the ledger event, and the
        campaign can no longer execute anything.
        """
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        stop_reason = reason or "closed by operator"
        requests_consumed = getattr(session, "requests_consumed", 0)
        try:
            payload = self._coordinator.close_campaign(stop_reason=stop_reason)
        except Exception:
            payload = {
                "campaign_id": campaign_id,
                "stop_reason": stop_reason,
                "requests_consumed": requests_consumed,
                "closed_epoch": self._now_int(),
                "note": ("closed by operator decision without a level-4 "
                         "envelope; the coordinator closeout was not "
                         "available and no authority was created"),
            }
        self._ledger(campaign_id).append(
            kind="closed", recorded_epoch=self._now_int(),
            detail={"stop_reason": payload.get("stop_reason", stop_reason),
                    "requests_consumed": payload.get("requests_consumed",
                                                     requests_consumed)})
        return payload

    def replay(self, campaign_id: str) -> Mapping[str, object]:
        """Fresh-process replay: verify every chain and recompute the state."""
        record = self._require_record(campaign_id)
        events = self._ledger(campaign_id).replay()
        session = self._coordinator.resume_campaign(campaign_id)
        token_ok = session.replay_token == session.replay_fingerprint()
        derived = derive_state(record, session, events, self._now_int())
        return {
            "schema_version": MANAGER_SCHEMA_VERSION,
            "campaign_id": campaign_id,
            "ledger_events": len(events),
            "events": [e.to_dict() for e in events],
            "session_replay_token_verified": token_ok,
            "derived_state": derived.to_dict(),
            "deterministic": True,
        }

    def readiness(self, campaign_id: str,
                  live_runner_available: bool = False
                  ) -> Tuple[ReadinessCheck, ...]:
        """The eight deterministic readiness checks for one campaign."""
        record = self._require_record(campaign_id)
        session = self._coordinator.resume_campaign(campaign_id)
        return compute_readiness(record, session, live_runner_available,
                                 self._now_int())

    def export_audit(self, campaign_id: str) -> Mapping[str, object]:
        """Deterministic audit dump.  Never includes secrets.

        Envelopes carry no credential material (credential policy NONE is the
        default) and no credential is ever read, stored or printed here.
        """
        record = self._require_record(campaign_id)
        events = self._ledger(campaign_id).replay()
        session = self._coordinator.resume_campaign(campaign_id)
        envelope = _envelope_of(session)
        return {
            "schema_version": MANAGER_SCHEMA_VERSION,
            "exported_epoch": self._now_int(),
            "record": record.to_dict(),
            "session": session.to_dict(),
            "envelope": envelope.to_dict() if envelope else None,
            "timeline": [e.to_dict() for e in events],
            "derived_state":
                derive_state(record, session, events,
                             self._now_int()).to_dict(),
            "readiness": [c.to_dict() for c in
                          compute_readiness(record, session,
                                            current_epoch=self._now_int())],
            "credentials_referenced": 0,
            "secrets_printed": 0,
        }

    # -- queries ---------------------------------------------------------

    def list_campaigns(self) -> Tuple[Mapping[str, object], ...]:
        """Every campaign with its derived state (read-only)."""
        out: List[Mapping[str, object]] = []
        now = self._now_int()
        for campaign_id in self._registry.list_ids():
            try:
                record = self._require_record(campaign_id)
                session = self._coordinator.resume_campaign(campaign_id)
                events = self._ledger(campaign_id).replay()
                derived = derive_state(record, session, events, now)
            except Exception as exc:
                # A campaign that cannot be replayed is reported FAILED_CLOSED
                # with its reason; it is never silently omitted or repaired.
                out.append({
                    "campaign_id": campaign_id,
                    "state": CampaignState.FAILED_CLOSED.value,
                    "blocker": "unreplayable: " + str(exc),
                    "program_id": "",
                    "capability_id": "",
                    "objective": "",
                    "selected_target": "",
                    "approval_state": "unknown",
                    "authorization_state": "unknown",
                    "budget": "unknown",
                    "next_actions": ["inspect the corrupted campaign state"],
                })
                continue
            envelope = _envelope_of(session)
            out.append({
                "campaign_id": campaign_id,
                "state": derived.state.value,
                "blocker": derived.blocker,
                "program_id": record.program_id,
                "capability_id": record.capability_id,
                "objective": record.objective,
                "selected_target": record.selected_target,
                "approval_state": "recorded" if record.approval_reference
                                  else "not_recorded",
                "authorization_state":
                    envelope.envelope_id if envelope else "no_envelope",
                "budget": ("%d/%d"
                           % (envelope.requests_consumed, envelope.max_total_requests)
                           if envelope else "no_envelope"),
                "evidence_count": len(session.evidence),
                "next_actions": list(derived.next_actions),
            })
        return tuple(out)

    # -- internals -------------------------------------------------------

    def _verify_not_terminal(self, record: CampaignRecord) -> None:
        session = self._coordinator.resume_campaign(record.campaign_id)
        # The ledger is part of the derivation: a recorded closure lives in the
        # event chain, not in the record, and must be replayed to be seen.
        events = self._ledger(record.campaign_id).replay()
        derived = derive_state(record, session, events, self._now_int())
        if is_terminal(derived.state):
            raise CampaignStateError(derived.state, derived.state,
                                     "terminal campaigns accept no further "
                                     "operator action")


def _selection_target(session: CampaignSession) -> str:
    if session.selection and session.selection.get("selected"):
        return str(session.selection["selected"].get("target_url", ""))
    return ""


def _deterministic_campaign_id(program_id: str, capability_id: str,
                               scope_fingerprint: str,
                               operation_identity: str = "") -> Optional[str]:
    """The campaign id ``start_campaign`` will assign, or None if unknown.

    Derivation is mirrored from :func:`agent.campaign_lifecycle._campaign_id`
    rather than reused by import so the check stays a pure preview of the id
    the coordinator is about to persist.  A blank scope fingerprint means
    discovery failed and the real id is not predictable, so the collision
    check is skipped rather than guessed at.
    """
    if not program_id or not capability_id or not scope_fingerprint:
        return None
    return _campaign_id(program_id, capability_id, scope_fingerprint,
                        operation_identity=operation_identity)


def _campaign_fingerprint(program_id: str, capability_id: str, objective: str,
                          scope_fingerprint: str, created_epoch: int) -> str:
    material = {"schema": RECORD_SCHEMA_VERSION, "program_id": program_id,
                "capability_id": capability_id, "objective": objective,
                "scope_fingerprint": scope_fingerprint,
                "created_epoch": created_epoch}
    return "campfp-" + sha256(_canonical(material)).hexdigest()[:16]


# Authorized caller-side execution surfaces, keyed by capability id.
#
# The frozen Phase 31 LiveValidationRunner is the surface for every ordinary
# capability, and remains the ONLY surface for all of them.  A capability
# whose own contract defines a different bounded transport names that surface
# here explicitly.
#
# This mapping is closed and code-owned.  It cannot be extended from
# configuration, environment, or caller input, so it does NOT reintroduce the
# "no second execution path" property that gate 15 exists to protect: a caller
# may only present one of these exact classes, and only for the capability that
# declares it.  A capability absent from this mapping is unchanged — Phase 31
# only.
_CAPABILITY_EXECUTION_SURFACES: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    "controlled_graphql_schema_acquisition": (
        ("agent.graphql_introspection", "GraphQLIntrospectionTransport"),
    ),
}

_PHASE31_SURFACE = (("agent.live_validation", "LiveValidationRunner"),)


def _authorized_execution_surfaces(capability_id: str) -> Tuple[Tuple[str, str], ...]:
    """The exact ``(module, qualname)`` pairs authorized as the caller-side
    execution surface for ``capability_id``.  Phase 31 is always included."""
    return _PHASE31_SURFACE + _CAPABILITY_EXECUTION_SURFACES.get(
        capability_id, ())


def _matches_surface(candidate: Any, surface: Tuple[str, str]) -> bool:
    module = getattr(type(candidate), "__module__", "") or ""
    qualname = getattr(type(candidate), "__qualname__", "") or ""
    return (module, qualname) == surface


def _is_authorized_execution_surface(capability_id: str, candidate: Any) -> bool:
    """True only for an exact class this capability declares as its surface."""
    if candidate is None:
        return False
    return any(_matches_surface(candidate, surface)
               for surface in _authorized_execution_surfaces(capability_id))


def _is_phase31_runner(candidate: Any) -> bool:
    """The runner must be the frozen Phase 31 LiveValidationRunner.

    Anything else -- a lambda, a mock, an alternate client -- is refused, so
    no second execution path can be introduced through the manager.
    """
    if candidate is None:
        return False
    module = getattr(type(candidate), "__module__", "") or ""
    qualname = getattr(type(candidate), "__qualname__", "") or ""
    return module == "agent.live_validation" and qualname == "LiveValidationRunner"


def CAPABILITY_NAMES() -> Tuple[str, ...]:
    """Registered capability ids, for gate 7's registry cross-check."""
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX
    return tuple(sorted(CAPABILITY_INDEX))


def _default_epoch() -> int:
    import time
    return int(time.time())


def validate_campaign_manager_contract() -> Tuple[str, ...]:
    """Self-check: the manager's invariants hold in this interpreter."""
    violations: List[str] = []
    for state in CampaignState:
        if state not in _TRANSITIONS:
            violations.append("state %s has no transition entry" % state.value)
        if is_terminal(state) and _TRANSITIONS.get(state, frozenset()):
            violations.append("terminal state %s must accept no transition"
                              % state.value)
    for state in (CampaignState.CLOSED, CampaignState.FAILED_CLOSED):
        if not is_terminal(state):
            violations.append("%s must be terminal" % state.value)
    # Every state in the linear loop must have a forward edge, otherwise the
    # research loop could dead-end somewhere the operator cannot leave.
    for state in _LINEAR[:-1]:
        nxt = _LINEAR[_LINEAR.index(state) + 1]
        if not transition_allowed(state, nxt):
            violations.append("linear transition %s -> %s is missing"
                              % (state.value, nxt.value))
    # The manager must never gain the ability to mint an envelope or open a
    # transport.  Checked mechanically, not by convention.
    import inspect
    source = inspect.getsource(CampaignManager)
    for forbidden in ("issue_campaign_authorization_envelope",
                      "envelope_issuance_authority",
                      "requests.get", "urllib.request.urlopen",
                      "http.client.HTTPConnection", "socket.socket",
                      "subprocess.Popen", "AutonomousHttpClient",
                      "AutonomousScanner", "AutonomousCrawler",
                      "AutonomousExploitEngine"):
        if forbidden in source:
            violations.append("CampaignManager must not reference " + forbidden)
    return tuple(violations)
