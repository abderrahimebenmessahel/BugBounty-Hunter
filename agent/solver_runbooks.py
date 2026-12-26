"""Executable SolverBot runbooks: detection to safe stop, per fault family.

The project already has diagnosis (:mod:`agent.solver_bot`), a retry budget
(:mod:`agent.recovery_policy`) and durable campaign recovery, but the operator
still had to know which of them applied to a given failure.  The live sprint
made that gap visible: a rate-window fault and an expired authorization both
reached an operator inbox, and only prose explained the difference.

This module turns the operator runbook into a decision an autonomous loop can
consult.  Every family has the six sections the runbook standard requires:

* **detection** -- the facts that place a fault in this family;
* **diagnosis** -- the questions that must be answered before acting;
* **permitted repair** -- the only actions allowed, expressed as named
  operations, never as free text or a policy edit;
* **validation** -- what must be read back from durable state to prove the
  repair happened;
* **escalation** -- what the operator is asked for when the bot may not act;
* **stop conditions** -- the facts under which no automatic action is taken.

THE HARD RULE.

Authorization, scope, approval, envelope, budget and policy failures are
*never* classified as transient and *never* retried.  A retry asks the same
gate the same question; the answer cannot change.  Those families either
request an operator action or stop.  The only families with automatic repair
are the ones where the state, not the authority, is wrong: a stale worker
lease, a ledger read that missed a landing event, a corrupt evidence file that
can be quarantined, a duplicate that must be refused, and a bounded transient
or rate deferral.

WHAT THIS MODULE DOES NOT DO.

It does not execute anything, issue an envelope, record an approval, widen a
scope, edit production code, delete evidence, or steal a live lease.  A
decision is advice consumed by the existing supervisor/scheduler; the durable
mechanisms they already own remain the only things that act.
"""

from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

__all__ = [
    "CircuitBreaker", "CircuitState", "FaultObservation", "RepairAction",
    "RunbookDecision", "RunbookDefinition", "RunbookEngine", "RunbookFamily",
    "RUNBOOKS", "runbook_definition", "validate_runbook_contract",
]

RUNBOOK_SCHEMA_VERSION = "bbh-solver-runbooks-v1"


class RunbookFamily(str, Enum):
    """The fault families the runbook standard names."""

    RATE_WINDOW = "rate_window"
    TRANSIENT_TRANSPORT = "transient_transport"
    SESSION_EXPIRED = "session_expired"
    ENVELOPE_REFRESH = "envelope_refresh"
    STALE_ROOTS_LOST_APPROVALS = "stale_roots_lost_approvals"
    WORKER_LEASE_CRASH = "worker_lease_crash"
    LEDGER_STATE_MISMATCH = "ledger_state_mismatch"
    EVIDENCE_CORRUPTION = "evidence_corruption"
    DUPLICATE_CIRCUIT_BREAKER = "duplicate_circuit_breaker"
    POLICY_REFUSAL = "policy_refusal"
    UNKNOWN = "unknown"


class RepairAction(str, Enum):
    """A named repair.  No action edits policy or invents authority."""

    WAIT_RETRY_AFTER = "wait_retry_after"
    RETRY_BOUNDED = "retry_bounded"
    REQUEST_REAUTHENTICATION = "request_reauthentication"
    REQUEST_ENVELOPE_REFRESH = "request_envelope_refresh"
    REBUILD_FROM_DURABLE_MARKERS = "rebuild_from_durable_markers"
    RECLAIM_STALE_LEASE = "reclaim_stale_lease"
    RECONCILE_LEDGER_STATE = "reconcile_ledger_state"
    QUARANTINE_EVIDENCE = "quarantine_evidence"
    QUARANTINE_LEASE_RECORD = "quarantine_lease_record"
    REFUSE_DUPLICATE = "refuse_duplicate"
    TRIP_CIRCUIT_BREAKER = "trip_circuit_breaker"
    STOP = "stop"
    NONE = "none"


#: Actions that would cross an authority boundary.  No runbook may list them
#: as permitted; the self-check enforces it.
PROHIBITED_REPAIRS: Tuple[str, ...] = (
    "issue_authorization_envelope",
    "record_approval",
    "widen_scope",
    "raise_budget_without_authorization",
    "delete_evidence",
    "fabricate_evidence",
    "steal_live_lease",
    "retry_policy_refusal",
    "edit_production_code",
)


@dataclass(frozen=True)
class RunbookDefinition:
    """One fault family's complete runbook."""

    family: RunbookFamily
    title: str
    detection: Tuple[str, ...]
    diagnosis: Tuple[str, ...]
    permitted_repairs: Tuple[RepairAction, ...]
    prohibited_repairs: Tuple[str, ...]
    validation: Tuple[str, ...]
    escalation: str
    stop_conditions: Tuple[str, ...]
    auto_applicable: bool
    max_attempts: int = 0
    cooldown_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": RUNBOOK_SCHEMA_VERSION,
            "family": self.family.value,
            "title": self.title,
            "detection": list(self.detection),
            "diagnosis": list(self.diagnosis),
            "permitted_repairs": [a.value for a in self.permitted_repairs],
            "prohibited_repairs": list(self.prohibited_repairs),
            "validation": list(self.validation),
            "escalation": self.escalation,
            "stop_conditions": list(self.stop_conditions),
            "auto_applicable": self.auto_applicable,
            "max_attempts": self.max_attempts,
            "cooldown_seconds": self.cooldown_seconds,
            "authorization_implied": False,
        }


_POLICY_PROHIBITIONS = (
    "issue_authorization_envelope", "record_approval", "widen_scope",
    "raise_budget_without_authorization", "retry_policy_refusal",
)


RUNBOOKS: Mapping[RunbookFamily, RunbookDefinition] = {
    RunbookFamily.RATE_WINDOW: RunbookDefinition(
        family=RunbookFamily.RATE_WINDOW,
        title="Rate window and Retry-After",
        detection=(
            "the transport returned 429 or a Retry-After header",
            "the scheduler recorded rate_window / rate_limited / rate_limited_approved",
            "the fault carries a finite retry_after value",
        ),
        diagnosis=(
            "is the deferral this engine's own window or the target's header?",
            "is retry_after finite, positive and no longer than the window?",
            "has this operation already spent its bounded deferral budget?",
            "does the reason also name an authorization, scope or policy refusal?",
        ),
        permitted_repairs=(RepairAction.WAIT_RETRY_AFTER,),
        prohibited_repairs=_POLICY_PROHIBITIONS,
        validation=(
            "the durable rate_deferred entry names this operation and a future epoch",
            "no request was issued before the durable deadline",
            "the deferral count is unchanged on a repeated read",
        ),
        escalation=(
            "after the bounded deferrals are spent, ask the operator whether to "
            "keep the campaign parked; never shorten the window automatically"),
        stop_conditions=(
            "retry_after is absent, negative or larger than one full window",
            "the reason also names an authorization, scope, approval or policy refusal",
            "the deferral budget for this operation is exhausted",
        ),
        auto_applicable=True, max_attempts=3, cooldown_seconds=60.0),
    RunbookFamily.TRANSIENT_TRANSPORT: RunbookDefinition(
        family=RunbookFamily.TRANSIENT_TRANSPORT,
        title="Transient transport failure",
        detection=(
            "the failure names a timeout, reset, DNS or temporary connection failure",
            "no authorization, scope, approval, envelope or policy word is present",
            "the operation is idempotent or was never observed to reach the target",
        ),
        diagnosis=(
            "was the failure before or after the request could have been sent?",
            "does the operation have a one-shot ledger claim that would refuse a repeat?",
            "is this the same operation failing repeatedly (circuit breaker)?",
        ),
        permitted_repairs=(RepairAction.RETRY_BOUNDED,),
        prohibited_repairs=_POLICY_PROHIBITIONS,
        validation=(
            "the durable attempt counter advanced exactly once",
            "the one-shot ledger still refuses a duplicate claim",
            "the retry budget is bounded and the next attempt is recorded",
        ),
        escalation=(
            "when the bounded retries are spent, ask the operator to inspect the "
            "transport; do not raise the retry budget automatically"),
        stop_conditions=(
            "the failure is a policy refusal in disguise",
            "the operation is non-idempotent and may have reached the target",
            "the retry budget is exhausted",
        ),
        auto_applicable=True, max_attempts=2, cooldown_seconds=5.0),
    RunbookFamily.SESSION_EXPIRED: RunbookDefinition(
        family=RunbookFamily.SESSION_EXPIRED,
        title="Expired session or credential",
        detection=(
            "the transport returned 401/403 for a credential that was previously valid",
            "the reason names an expired session, rejected credential or login redirect",
            "the envelope itself is still current",
        ),
        diagnosis=(
            "is the rejected credential a session token or the authorization envelope?",
            "is the credential reference still bound to this program and principal?",
            "would a retry reuse the same rejected credential?",
        ),
        permitted_repairs=(RepairAction.REQUEST_REAUTHENTICATION,),
        prohibited_repairs=_POLICY_PROHIBITIONS + ("reuse_rejected_credential",),
        validation=(
            "no request was issued with the rejected credential",
            "an operator input request names the credential reference, not the value",
            "the answer resumes the exact run and stage that asked",
        ),
        escalation=(
            "ask the operator to refresh the credential reference in the project's "
            "secure configuration; never ask for or store the secret value"),
        stop_conditions=(
            "the rejected credential is the authorization envelope itself",
            "the credential reference does not belong to this program/principal",
            "a credential-shaped value was supplied as the answer",
        ),
        auto_applicable=False),
    RunbookFamily.ENVELOPE_REFRESH: RunbookDefinition(
        family=RunbookFamily.ENVELOPE_REFRESH,
        title="Envelope expiry, budget or refresh",
        detection=(
            "the envelope is missing, expired, exhausted or fingerprint-tampered",
            "the manager's state is AWAITING_AUTHORIZATION, EXPIRED or BUDGET_EXHAUSTED",
            "the reason names an envelope, authorization or budget bound",
        ),
        diagnosis=(
            "is the envelope missing, expired, tampered or merely out of budget?",
            "does a recorded approval and authorization reference still exist?",
            "is the request for a *new* envelope or for reusing an old one?",
        ),
        permitted_repairs=(RepairAction.REQUEST_ENVELOPE_REFRESH,),
        prohibited_repairs=_POLICY_PROHIBITIONS,
        validation=(
            "the new envelope was issued outside the engine with a distinct "
            "authorization and approval reference",
            "the envelope fingerprint matches its material and covers the exact target",
            "the old envelope is not silently reused or widened",
        ),
        escalation=(
            "ask the operator to issue a fresh envelope through the authorized "
            "issuance path; the bot never self-issues"),
        stop_conditions=(
            "the envelope fingerprint does not match its material (tamper)",
            "the authorization and approval references are the same",
            "the request is to widen the scope or raise the budget without a new decision",
        ),
        auto_applicable=False),
    RunbookFamily.STALE_ROOTS_LOST_APPROVALS: RunbookDefinition(
        family=RunbookFamily.STALE_ROOTS_LOST_APPROVALS,
        title="Stale evidence roots and lost approvals",
        detection=(
            "a state row names an evidence root that no longer exists",
            "an approval or input answer is missing from state but a durable "
            "approvals_recorded/ or input_answers/ marker exists",
            "the failure names a stale root, lost approval or unreadable record",
        ),
        diagnosis=(
            "does the durable marker exist, and does it bind the exact fingerprint?",
            "is the state row a projection that can be rebuilt without new authority?",
            "would rebuilding change an approval's meaning or scope?",
        ),
        permitted_repairs=(RepairAction.REBUILD_FROM_DURABLE_MARKERS,),
        prohibited_repairs=_POLICY_PROHIBITIONS,
        validation=(
            "the rebuilt row carries the durable marker's exact fingerprint",
            "the approval reference value is still absent from the journal",
            "a second rebuild is a no-op",
        ),
        escalation=(
            "when no durable marker exists, ask the operator to supply the approval "
            "or the root; never infer one from a state row"),
        stop_conditions=(
            "the durable marker binds a different fingerprint or scope",
            "rebuilding would create an approval that was never recorded",
            "the root exists but is unreadable (evidence corruption, not staleness)",
        ),
        auto_applicable=True, max_attempts=1),
    RunbookFamily.WORKER_LEASE_CRASH: RunbookDefinition(
        family=RunbookFamily.WORKER_LEASE_CRASH,
        title="Worker lease and crash recovery",
        detection=(
            "worker.json names a holder whose process is dead or whose lease lapsed",
            "worker.json is torn, unreadable or carries no fencing token",
            "this worker lost the campaign to a newer lease generation",
        ),
        diagnosis=(
            "is the recorded holder alive, and is the lease still fresh?",
            "is the lease file a complete record with a monotonic fencing token?",
            "is this worker the same id but an older generation?",
        ),
        permitted_repairs=(RepairAction.RECLAIM_STALE_LEASE,),
        prohibited_repairs=_POLICY_PROHIBITIONS + ("steal_live_lease",),
        validation=(
            "the new lease carries a strictly greater fencing token",
            "the previous holder's token is refused before any mutation",
            "the reclaimer's pid is alive and the lease is fresh",
        ),
        escalation=(
            "when the holder is alive or the lease is torn, ask the operator to "
            "resolve it; never overwrite a live or ambiguous lease"),
        stop_conditions=(
            "the holder process is alive and the lease is fresh",
            "the lease is torn and liveness cannot be established",
            "the fencing token is absent or not monotonic",
        ),
        auto_applicable=True, max_attempts=1),
    RunbookFamily.LEDGER_STATE_MISMATCH: RunbookDefinition(
        family=RunbookFamily.LEDGER_STATE_MISMATCH,
        title="Ledger and state mismatch",
        detection=(
            "state claims an execution completed but the ledger lacks evidence_retained",
            "the ledger names a retention the state classified inconclusive",
            "the absorption's idempotence guard blocked a corrected record",
        ),
        diagnosis=(
            "does the durable ledger now name a retention for this exact execution?",
            "does the retained observation carry a digest and a response record?",
            "would the correction manufacture evidence the ledger does not name?",
        ),
        permitted_repairs=(RepairAction.RECONCILE_LEDGER_STATE,),
        prohibited_repairs=_POLICY_PROHIBITIONS + ("fabricate_evidence",),
        validation=(
            "the corrected record names the ledger's own retention fact",
            "the correction is recorded once and a second pass is a no-op",
            "a ledger that names no retention leaves the record unchanged",
        ),
        escalation=(
            "when the ledger root is missing or unreadable, ask the operator to "
            "restore it; never reclassify from an absent ledger"),
        stop_conditions=(
            "the ledger and state disagree and neither can be read",
            "the only way to agree would be to invent a retention event",
            "the record's evidence digest does not match its bytes",
        ),
        auto_applicable=True, max_attempts=1),
    RunbookFamily.EVIDENCE_CORRUPTION: RunbookDefinition(
        family=RunbookFamily.EVIDENCE_CORRUPTION,
        title="Evidence corruption and quarantine",
        detection=(
            "a retained evidence file cannot be read or parsed",
            "a stored digest does not match the bytes",
            "an observation names a response record that is missing",
        ),
        diagnosis=(
            "is the corruption in the evidence or in the index that points at it?",
            "can the original bytes be copied aside before any repair?",
            "does the campaign need the evidence to remain valid?",
        ),
        permitted_repairs=(RepairAction.QUARANTINE_EVIDENCE,),
        prohibited_repairs=_POLICY_PROHIBITIONS + ("delete_evidence",),
        validation=(
            "the quarantined copy's SHA-256 equals the source bytes",
            "the original path is untouched or marked unusable, never truncated",
            "the observation is excluded from claims until the operator restores it",
        ),
        escalation=(
            "tell the operator which evidence was quarantined and where; the "
            "campaign cannot claim the observation while it is quarantined"),
        stop_conditions=(
            "quarantine cannot be written (disk or permission failure)",
            "the evidence is the only copy and the copy cannot be verified",
            "the corruption reaches the authorization or approval material",
        ),
        auto_applicable=True, max_attempts=1),
    RunbookFamily.DUPLICATE_CIRCUIT_BREAKER: RunbookDefinition(
        family=RunbookFamily.DUPLICATE_CIRCUIT_BREAKER,
        title="Duplicate execution prevention and circuit breaker",
        detection=(
            "the operation fingerprint or one-shot ledger identity was already claimed",
            "the same operation failed identically N times in a row",
            "a no-progress detector reports an unchanged durable state",
        ),
        diagnosis=(
            "is this a duplicate identity, a repeated fault, or a spin?",
            "does a one-shot ledger claim already exist for this identity?",
            "has the breaker threshold been reached for this key?",
        ),
        permitted_repairs=(RepairAction.REFUSE_DUPLICATE,
                           RepairAction.TRIP_CIRCUIT_BREAKER),
        prohibited_repairs=_POLICY_PROHIBITIONS + ("delete_evidence",),
        validation=(
            "the duplicate was refused and no second request was issued",
            "the breaker state is recorded with the key and the count",
            "the campaign is parked or stopped, not retried around the breaker",
        ),
        escalation=(
            "after the breaker trips, ask the operator to inspect the repeated "
            "failure; do not reset the breaker automatically"),
        stop_conditions=(
            "the duplicate identity is already claimed by a completed execution",
            "the breaker threshold is reached",
            "the repeated failure is a policy refusal",
        ),
        auto_applicable=True, max_attempts=1),
    RunbookFamily.POLICY_REFUSAL: RunbookDefinition(
        family=RunbookFamily.POLICY_REFUSAL,
        title="Authorization, scope or policy refusal",
        detection=(
            "the reason names an authorization, scope, approval, envelope, budget "
            "or policy refusal",
            "the manager's gates refused the operation",
            "the target or capability is outside the envelope",
        ),
        diagnosis=(
            "which named gate refused, and what exact fact is missing?",
            "is the operator the only source of that fact?",
            "would retrying change any input to the gate?",
        ),
        permitted_repairs=(RepairAction.STOP,),
        prohibited_repairs=PROHIBITED_REPAIRS,
        validation=(
            "no request was issued and no budget was spent",
            "the refusal reason is recorded without a secret value",
            "an operator request names the missing fact, not a workaround",
        ),
        escalation=(
            "ask the operator for the missing authorization, scope decision or "
            "approval; the refusal is not a transient error"),
        stop_conditions=(
            "always: this family is never retried",
            "the refusal is for a target outside the program's scope",
            "the refusal is for a capability or method the envelope does not carry",
        ),
        auto_applicable=False),
    RunbookFamily.UNKNOWN: RunbookDefinition(
        family=RunbookFamily.UNKNOWN,
        title="Unclassified failure",
        detection=("no detection rule matched",),
        diagnosis=("inspect the bounded diagnostics and the journal",),
        permitted_repairs=(RepairAction.STOP,),
        prohibited_repairs=PROHIBITED_REPAIRS,
        validation=(
            "no request was issued and no repair was attempted",
            "the failure is recorded for review",
        ),
        escalation="ask the operator to inspect the diagnostics",
        stop_conditions=("always: an unclassified failure is never retried",),
        auto_applicable=False),
}


def runbook_definition(family: RunbookFamily) -> RunbookDefinition:
    return RUNBOOKS[family]


# ---------------------------------------------------------------------------
# The observation and the decision
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FaultObservation:
    """The facts a caller knows about one fault.

    Every field defaults to "unknown" rather than a permissive value: a
    runbook must see a positive fact before it may act.  ``reason`` is the
    only free text and is used for classification, never for a repair value.
    """

    reason: str = ""
    failure_class: str = ""
    fault_type: str = ""
    attempts: int = 0
    retry_after: float = 0.0
    #: True when the scheduler has already persisted the exact deadline for
    #: this deferral.  The duration then lives in the durable record and the
    #: decision does not need to invent one.
    durable_deferral_present: bool = False
    #: True only when the transport may already have delivered the operation.
    #: A retry after that point is safe only for an idempotent operation.
    operation_may_have_been_sent: bool = False
    operation_idempotent: bool = False
    envelope_state: str = ""          # valid | expired | missing | tampered | exhausted
    credential_state: str = ""        # valid | expired | rejected | unknown
    durable_marker_present: bool = False
    root_present: bool = True
    evidence_readable: bool = True
    evidence_digest_matches: bool = True
    lease_state: str = ""             # none | live | stale | dead | torn | same_worker
    ledger_claims_retention: bool = False
    state_claims_executed: bool = False
    duplicate_identity: bool = False
    no_progress_passes: int = 0
    consecutive_failures: int = 0
    breaker_threshold: int = 3


@dataclass(frozen=True)
class RunbookDecision:
    """One immutable runbook decision.

    ``allowed`` means the *prescribed action* is permitted by this runbook.
    It is not an authorization to execute: ``auto_applicable`` is the only
    field a loop may act on without an operator, and every decision carries
    ``authorization_implied=False`` and ``boundary="STOP"``.  A decision with
    ``action=STOP`` may have ``allowed=True`` (stopping is always permitted)
    while ``auto_applicable`` is false and ``stop`` is true.
    """

    family: RunbookFamily
    action: RepairAction
    allowed: bool
    reason: str
    validation: Tuple[str, ...]
    escalation: str
    stop: bool
    requires_operator: bool
    auto_applicable: bool
    retry_after: float = 0.0
    attempts_remaining: int = 0
    boundary: str = "STOP"
    authorization_implied: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": RUNBOOK_SCHEMA_VERSION,
            "family": self.family.value,
            "action": self.action.value,
            "allowed": self.allowed,
            "reason": self.reason,
            "validation": list(self.validation),
            "escalation": self.escalation,
            "stop": self.stop,
            "requires_operator": self.requires_operator,
            "auto_applicable": self.auto_applicable,
            "retry_after": round(float(self.retry_after), 3),
            "attempts_remaining": self.attempts_remaining,
            "boundary": self.boundary,
            "authorization_implied": self.authorization_implied,
        }


# ---------------------------------------------------------------------------
# Circuit breaker
# ---------------------------------------------------------------------------


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class _Circuit:
    failures: int = 0
    opened_epoch: float = 0.0
    state: str = CircuitState.CLOSED.value


class CircuitBreaker:
    """A bounded, keyed breaker for repeated identical faults.

    ``record_failure`` opens the circuit at ``threshold``; while open, every
    ``allow`` is false until ``cooldown_seconds`` elapses, then one half-open
    probe is allowed.  A success closes the circuit.  The key set is bounded,
    so a hostile or noisy fault vocabulary cannot grow memory without limit.
    """

    def __init__(self, *, threshold: int = 3, cooldown_seconds: float = 300.0,
                 max_keys: int = 1000,
                 current_epoch: Optional[Any] = None) -> None:
        self._threshold = max(2, int(threshold))
        self._cooldown = max(0.0, float(cooldown_seconds))
        self._max_keys = max(1, int(max_keys))
        self._now = current_epoch or time.time
        self._circuits: Dict[str, _Circuit] = {}
        self._lock = threading.RLock()

    def allow(self, key: str) -> bool:
        with self._lock:
            circuit = self._circuits.get(str(key))
            if circuit is None or circuit.state == CircuitState.CLOSED.value:
                return True
            elapsed = float(self._now()) - circuit.opened_epoch
            if circuit.state == CircuitState.OPEN.value \
                    and elapsed >= self._cooldown:
                circuit.state = CircuitState.HALF_OPEN.value
                return True
            return False

    def record_failure(self, key: str) -> str:
        with self._lock:
            key = str(key)
            circuit = self._circuits.get(key)
            if circuit is None:
                if len(self._circuits) >= self._max_keys:
                    # Evict the oldest closed circuit; an open one is never
                    # silently forgotten while it is blocking work.
                    for candidate, value in list(self._circuits.items()):
                        if value.state == CircuitState.CLOSED.value:
                            del self._circuits[candidate]
                            break
                    else:
                        return CircuitState.OPEN.value
                circuit = _Circuit()
                self._circuits[key] = circuit
            circuit.failures += 1
            if circuit.state == CircuitState.HALF_OPEN.value or \
                    circuit.failures >= self._threshold:
                circuit.state = CircuitState.OPEN.value
                circuit.opened_epoch = float(self._now())
            return circuit.state

    def record_success(self, key: str) -> None:
        with self._lock:
            self._circuits.pop(str(key), None)

    def state_of(self, key: str) -> str:
        with self._lock:
            circuit = self._circuits.get(str(key))
            return circuit.state if circuit else CircuitState.CLOSED.value


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------


class RunbookEngine:
    """Classify a fault into exactly one runbook and one bounded decision."""

    def __init__(self, breaker: Optional[CircuitBreaker] = None) -> None:
        self._breaker = breaker or CircuitBreaker()

    def decide(self, observation: FaultObservation) -> RunbookDecision:
        text = ("%s %s %s" % (observation.reason, observation.failure_class,
                              observation.fault_type)).lower()
        # 1. Policy first: no other signal may turn a policy refusal into a
        #    retryable or auto-rebuildable fault, whatever the reason also
        #    contains.  A scope/authorization refusal that happens to say
        #    "lost approval" is still a refusal.
        if self._is_policy(text, observation):
            return self._policy(text, observation)
        # 2. A stale evidence root or a lost approval *marker* is a projection
        #    problem, not an authority refusal: a durable marker may already
        #    hold the exact fingerprint.  The runbook still stops when no
        #    marker exists; it never invents an approval.
        if ("stale root" in text or "lost approval" in text
                or "approval not found" in text
                or "stale evidence root" in text):
            return self._stale_root(observation)
        # 2. Explicit session/envelope facts.
        if observation.envelope_state in ("expired", "exhausted"):
            return self._from(RunbookFamily.ENVELOPE_REFRESH,
                              RepairAction.REQUEST_ENVELOPE_REFRESH,
                              allowed=True, operator=True, stop=False,
                              reason="the envelope is %s; only a fresh "
                                     "issuance outside the engine can resume"
                                     % observation.envelope_state)
        if observation.envelope_state == "tampered":
            return self._policy(text, observation,
                                reason="the envelope fingerprint does not match "
                                       "its material; this is a tamper refusal")
        if observation.credential_state in ("expired", "rejected"):
            return self._from(RunbookFamily.SESSION_EXPIRED,
                              RepairAction.REQUEST_REAUTHENTICATION,
                              allowed=True, operator=True, stop=False,
                              reason="the credential/session was rejected; the "
                                     "same value must not be retried")
        # 3. Lease facts.  A live or torn lease is never overwritten.
        if observation.lease_state:
            return self._lease(observation)
        # 4. Evidence corruption before ledger mismatch: an unreadable record
        #    cannot be reconciled from.
        if not observation.evidence_readable or \
                not observation.evidence_digest_matches:
            return self._from(
                RunbookFamily.EVIDENCE_CORRUPTION,
                RepairAction.QUARANTINE_EVIDENCE,
                allowed=True, operator=False, stop=False,
                reason="the evidence file is unreadable or its digest does not "
                       "match; quarantine a verified copy before any other work")
        # 5. Ledger/state disagreement.
        if observation.state_claims_executed != \
                observation.ledger_claims_retention:
            return self._ledger(observation)
        # 6. Duplicate identity or repeated identical failure.
        if observation.duplicate_identity or \
                observation.consecutive_failures >= observation.breaker_threshold:
            return self._duplicate(observation)
        # 7. Stale roots and lost approvals.
        if (not observation.root_present or "stale root" in text
                or "lost approval" in text or "approval not found" in text):
            return self._stale_root(observation)
        # 8. Rate window.
        if observation.retry_after > 0 or "rate" in text or "429" in text \
                or "too many requests" in text:
            return self._rate(observation)
        # 9. Transient transport.
        if any(word in text for word in (
                "timeout", "timed out", "transient", "connection reset",
                "connection aborted", "temporary failure", "network")):
            return self._transient(observation)
        # 10. Unknown: stop, never guess.
        return self._from(
            RunbookFamily.UNKNOWN, RepairAction.STOP,
            allowed=False, operator=True, stop=True,
            reason="no runbook matched this failure; an unclassified fault is "
                   "never retried")

    # -- classification helpers -------------------------------------------

    @staticmethod
    def _is_policy(text: str, observation: FaultObservation) -> bool:
        if observation.failure_class in (
                "scope_or_policy_blocked", "authorization_invalid_or_stale"):
            return True
        if observation.failure_class == "budget_exhausted":
            return True
        policy_words = (
            "scope violation", "out of scope", "not in scope",
            "outside the scope", "outside scope", "program's scope",
            "program scope", "policy refusal", "not bound",
            "authorization", "unauthorized", "not authorized",
            "approval missing", "approval not recorded", "approval required",
            "approval refused", "envelope", "budget exhausted",
            "budget is exhausted", "budget spent", "budget bound",
            "budget insufficient", "budget refused", "forbidden",
            "capability is not", "method is not", "credential rejected",
            "credential expired", "session expired")
        return any(word in text for word in policy_words)

    def _policy(self, text: str, observation: FaultObservation,
                reason: str = "") -> RunbookDecision:
        expired_authority = ("expired" in text and "envelope" in text) or (
            "expired" in text and "authorization" in text)
        if observation.envelope_state == "expired" or expired_authority:
            family = RunbookFamily.ENVELOPE_REFRESH
            action = RepairAction.REQUEST_ENVELOPE_REFRESH
            stop = False
        elif observation.credential_state in ("expired", "rejected") or \
                "credential" in text or "session" in text:
            family = RunbookFamily.SESSION_EXPIRED
            action = RepairAction.REQUEST_REAUTHENTICATION
            stop = False
        else:
            family = RunbookFamily.POLICY_REFUSAL
            action = RepairAction.STOP
            stop = True
        return self._from(
            family, action, allowed=True, operator=True, stop=stop,
            reason=reason or ("a scope, authorization, approval, envelope or "
                              "budget gate refused; this family is never "
                              "retried"))

    def _lease(self, observation: FaultObservation) -> RunbookDecision:
        state = str(observation.lease_state)
        if state == "live":
            return self._from(
                RunbookFamily.WORKER_LEASE_CRASH, RepairAction.STOP,
                allowed=False, operator=True, stop=True,
                reason="the lease holder is alive and fresh; a second worker "
                       "must not steal it")
        if state in ("stale", "dead"):
            return self._from(
                RunbookFamily.WORKER_LEASE_CRASH,
                RepairAction.RECLAIM_STALE_LEASE,
                allowed=True, operator=False, stop=False,
                reason="the recorded holder is %s; a re-claim with a strictly "
                       "greater fencing token is the only permitted repair"
                       % state)
        if state in ("torn", "corrupt"):
            return self._from(
                RunbookFamily.WORKER_LEASE_CRASH,
                RepairAction.QUARANTINE_LEASE_RECORD,
                allowed=False, operator=True, stop=True,
                reason="the lease file is torn; liveness cannot be established, "
                       "so no worker may overwrite it")
        if state == "same_worker":
            return self._from(
                RunbookFamily.WORKER_LEASE_CRASH,
                RepairAction.RECLAIM_STALE_LEASE,
                allowed=True, operator=False, stop=False,
                reason="the same worker id presented an older generation; only "
                       "a matching fencing token may renew")
        return self._from(
            RunbookFamily.WORKER_LEASE_CRASH, RepairAction.STOP,
            allowed=False, operator=True, stop=True,
            reason="the lease state is unknown; no automatic action")

    def _ledger(self, observation: FaultObservation) -> RunbookDecision:
        if observation.root_present is False:
            return self._from(
                RunbookFamily.LEDGER_STATE_MISMATCH,
                RepairAction.RECONCILE_LEDGER_STATE,
                allowed=False, operator=True, stop=True,
                reason="the durable ledger root is missing; a missing ledger is "
                       "not a reconciliation input")
        if observation.ledger_claims_retention:
            return self._from(
                RunbookFamily.LEDGER_STATE_MISMATCH,
                RepairAction.RECONCILE_LEDGER_STATE,
                allowed=True, operator=False, stop=False,
                reason="the durable ledger names a retention the state did not "
                       "absorb; re-read the ledger and correct the record")
        return self._from(
            RunbookFamily.LEDGER_STATE_MISMATCH,
            RepairAction.RECONCILE_LEDGER_STATE,
            allowed=False, operator=True, stop=True,
            reason="state and ledger disagree and the ledger names no retention; "
                   "the correction would have to invent evidence")

    def _duplicate(self, observation: FaultObservation) -> RunbookDecision:
        if observation.duplicate_identity:
            return self._from(
                RunbookFamily.DUPLICATE_CIRCUIT_BREAKER,
                RepairAction.REFUSE_DUPLICATE,
                allowed=True, operator=False, stop=False,
                reason="the one-shot ledger already claimed this identity; the "
                       "duplicate is refused, not retried")
        return self._from(
            RunbookFamily.DUPLICATE_CIRCUIT_BREAKER,
            RepairAction.TRIP_CIRCUIT_BREAKER,
            allowed=True, operator=True, stop=True,
            reason="the same failure repeated %d times; the breaker opens and "
                   "the campaign stops rather than spin"
                   % observation.consecutive_failures)

    def _stale_root(self, observation: FaultObservation) -> RunbookDecision:
        if observation.durable_marker_present:
            return self._from(
                RunbookFamily.STALE_ROOTS_LOST_APPROVALS,
                RepairAction.REBUILD_FROM_DURABLE_MARKERS,
                allowed=True, operator=False, stop=False,
                reason="a durable marker exists and binds the exact fingerprint; "
                       "the state row is a projection that can be rebuilt")
        return self._from(
            RunbookFamily.STALE_ROOTS_LOST_APPROVALS,
            RepairAction.REBUILD_FROM_DURABLE_MARKERS,
            allowed=False, operator=True, stop=True,
            reason="no durable marker exists; rebuilding would invent an "
                   "approval or a root")

    def _rate(self, observation: FaultObservation) -> RunbookDecision:
        retry_after = float(observation.retry_after or 0.0)
        definition = RUNBOOKS[RunbookFamily.RATE_WINDOW]
        remaining = max(0, definition.max_attempts - int(observation.attempts))
        if retry_after <= 0 and observation.durable_deferral_present:
            return self._from(
                RunbookFamily.RATE_WINDOW, RepairAction.WAIT_RETRY_AFTER,
                allowed=True, operator=False, stop=False,
                reason="the durable deferral names the exact deadline; wait "
                       "for that record rather than an invented duration",
                retry_after=0.0, attempts_remaining=remaining)
        if retry_after <= 0 or retry_after > 3600:
            return self._from(
                RunbookFamily.RATE_WINDOW, RepairAction.STOP,
                allowed=False, operator=True, stop=True,
                reason="the retry-after is absent or outside a sane bounded "
                       "window; an unbounded wait would starve the campaign")
        if remaining <= 0:
            return self._from(
                RunbookFamily.RATE_WINDOW, RepairAction.STOP,
                allowed=False, operator=True, stop=True,
                reason="the bounded rate deferral budget is spent",
                retry_after=retry_after, attempts_remaining=0)
        return self._from(
            RunbookFamily.RATE_WINDOW, RepairAction.WAIT_RETRY_AFTER,
            allowed=True, operator=False, stop=False,
            reason="the approved operation remains valid and only its cadence "
                   "is closed; wait %.1fs for the durable window" % retry_after,
            retry_after=retry_after, attempts_remaining=remaining)

    def _transient(self, observation: FaultObservation) -> RunbookDecision:
        if observation.operation_may_have_been_sent and \
                not observation.operation_idempotent:
            return self._from(
                RunbookFamily.TRANSIENT_TRANSPORT, RepairAction.STOP,
                allowed=False, operator=True, stop=True,
                reason="the operation may already have reached the target and "
                       "is not idempotent; a retry could duplicate it")
        definition = RUNBOOKS[RunbookFamily.TRANSIENT_TRANSPORT]
        remaining = max(0, definition.max_attempts - int(observation.attempts))
        if remaining <= 0:
            return self._from(
                RunbookFamily.TRANSIENT_TRANSPORT, RepairAction.STOP,
                allowed=False, operator=True, stop=True,
                reason="the bounded transient retry budget is spent",
                attempts_remaining=0)
        return self._from(
            RunbookFamily.TRANSIENT_TRANSPORT, RepairAction.RETRY_BOUNDED,
            allowed=True, operator=False, stop=False,
            reason="the failure names a transient transport condition and no "
                   "policy word; %d bounded retry(s) remain" % remaining,
            attempts_remaining=remaining,
            retry_after=definition.cooldown_seconds)

    def _from(self, family: RunbookFamily, action: RepairAction, *,
              allowed: bool, operator: bool, stop: bool, reason: str,
              retry_after: float = 0.0, attempts_remaining: int = 0
              ) -> RunbookDecision:
        definition = RUNBOOKS[family]
        return RunbookDecision(
            family=family, action=action, allowed=allowed, reason=reason,
            validation=definition.validation,
            escalation=definition.escalation, stop=stop,
            requires_operator=operator,
            auto_applicable=bool(definition.auto_applicable and allowed
                                 and not operator),
            retry_after=retry_after,
            attempts_remaining=attempts_remaining)


def validate_runbook_contract() -> Tuple[str, ...]:
    """Self-check every runbook's six sections and the hard no-retry rule."""
    violations = []
    for family, definition in RUNBOOKS.items():
        if definition.family is not family:
            violations.append("%s: family mismatch" % family.value)
        for name in ("title", "escalation"):
            if not str(getattr(definition, name)).strip():
                violations.append("%s: empty %s" % (family.value, name))
        for name in ("detection", "diagnosis", "permitted_repairs",
                     "validation", "stop_conditions"):
            if not getattr(definition, name):
                violations.append("%s: empty %s" % (family.value, name))
        permitted = {action.value if isinstance(action, RepairAction)
                     else str(action) for action in definition.permitted_repairs}
        if permitted & set(PROHIBITED_REPAIRS):
            violations.append("%s: a prohibited repair is permitted"
                              % family.value)
        if family in (RunbookFamily.POLICY_REFUSAL,
                      RunbookFamily.SESSION_EXPIRED,
                      RunbookFamily.ENVELOPE_REFRESH,
                      RunbookFamily.UNKNOWN):
            retry_actions = {RepairAction.RETRY_BOUNDED.value,
                             RepairAction.WAIT_RETRY_AFTER.value}
            if permitted & retry_actions:
                violations.append("%s: a policy family may not retry"
                                  % family.value)
        if definition.max_attempts < 0:
            violations.append("%s: negative attempt bound" % family.value)
    engine = RunbookEngine()
    policy = engine.decide(FaultObservation(
        reason="scope violation: the target is not in the program's scope",
        failure_class="scope_or_policy_blocked"))
    if policy.action is not RepairAction.STOP or not policy.stop:
        violations.append("a scope refusal was not a stop")
    rate = engine.decide(FaultObservation(
        reason="rate window", failure_class="rate_window", retry_after=5.0))
    if rate.action is not RepairAction.WAIT_RETRY_AFTER:
        violations.append("a bounded rate window was not a wait")
    auth = engine.decide(FaultObservation(
        reason="authorization expired", envelope_state="expired"))
    if auth.action is not RepairAction.REQUEST_ENVELOPE_REFRESH \
            or auth.auto_applicable:
        violations.append("an expired envelope was auto-applied")
    live = engine.decide(FaultObservation(lease_state="live"))
    if live.action is not RepairAction.STOP:
        violations.append("a live lease was not a stop")
    return tuple(violations)
