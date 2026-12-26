"""The durable hypothesis ledger: what is claimed, what is known, what is next.

A hypothesis is a research question with a *falsification condition*.  This
module keeps those questions as versioned, fingerprinted records instead of
prose in a campaign journal, so a restart re-reads exactly what was claimed,
what evidence supported or contradicted it, which test state is still missing,
and what the next experiment is for each possible outcome.

THE MODEL.

``HypothesisRecord`` names the claim and the vulnerability family it belongs
to, the capability that would answer it, the supporting and contradicting
evidence references, the preconditions with their tri-state state, the missing
test state, the alternative explanations a reviewer must consider, the
conditions that would falsify it, its estimated information gain and request
cost, the authorization it would need, the observed outcome history, and one
``NextAction`` for each of the five outcomes (``SAME``, ``DELTA``,
``INCONCLUSIVE``, ``BLOCKED``, ``FAILED``).

The record is a *claim*, not a finding.  Its status is derived from its
outcome history, never asserted:

* no outcome yet -> ``HYPOTHESIS``;
* a ``DELTA`` outcome -> ``SUPPORTED`` (the evidence references it names are
  required);
* a ``SAME`` outcome -> ``REFUTED`` (the same references are required);
* an ``INCONCLUSIVE`` or ``BLOCKED`` outcome -> ``INCONCLUSIVE`` / ``BLOCKED``;
* a ``FAILED`` execution -> the hypothesis stays a hypothesis: an operation
  that did not produce evidence cannot refute anything.

The ledger is the durable half:

* immutable identity from ``(program, claim, family, capability)``, so evidence
  accumulation revises one record instead of forking it;
* a fingerprint recomputed on load: a tampered record or document refuses;
* atomic writes, so a crash never leaves a half-written ledger;
* **exactly-once outcomes**: an operation fingerprint can be recorded once, for
  one hypothesis, and never again.  That is the duplicate-prevention key a
  restart consults, and it is why ``agent.adaptive_planner`` does not schedule
  the same experiment twice.

WHAT THIS MODULE IS NOT.

It is not an authority, an execution path or a second evidence schema.  It
holds references and deterministic derivations.  ``to_reference()`` produces
Model 2's published ``bbh-hypothesis-ref-v1`` object; it refuses to publish a
``supported``/``refuted`` reference without the attestation ids that contract
requires.  The ledger issues no request, mints no authorization, and never
records a finding.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

__all__ = [
    "LEDGER_SCHEMA_VERSION", "RECORD_SCHEMA_VERSION",
    "HypothesisLedgerError", "HypothesisFamily", "HypothesisStatus",
    "OutcomeKind", "NextStrategy", "NextAction", "Precondition",
    "OutcomeRecord", "HypothesisRecord", "derive_hypothesis_id",
    "derive_action_id", "HypothesisLedger", "default_next_actions",
]

LEDGER_SCHEMA_VERSION = "bbh-hypothesis-ledger-v1"
RECORD_SCHEMA_VERSION = "bbh-hypothesis-record-v1"

#: Domain separator for content-addressed identity.  A ledger id is stable
#: across evidence accumulation, so it names the question, not one revision.
_HYPOTHESIS_ID_DOMAIN = "bbh-hypothesis-identity-v1"
_ACTION_ID_DOMAIN = "bbh-hypothesis-action-v1"
_FINGERPRINT_DOMAIN = "bbh-hypothesis-fingerprint-v1"

#: A dedup key is either the canonical scheduler's operation fingerprint
#: (``opfp-`` + 16 hex) or, before the canonical preparation path has bound
#: one, this module's content-addressed action id (``act-`` + 16 hex).
_DEDUP_KEY_RE = re.compile(r"^(?:opfp|act)-[0-9a-f]{16}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
MAX_TEXT = 512
_PROMOTION_PREFIXES = ("confirmed", "verified:", "verified ",
                       "demonstrated", "proven")

#: The five outcomes the directive names, in a fixed order.  The planner and
#: the serialized record both use this order so a restart compares like with
#: like.
OUTCOME_ORDER: Tuple[str, ...] = (
    "same", "delta", "inconclusive", "blocked", "failed")


class HypothesisLedgerError(ValueError):
    """The ledger contract was violated.  Fail closed."""


class HypothesisFamily(str, Enum):
    """The vulnerability family a hypothesis belongs to."""

    AUTHORIZATION = "authorization"
    DATA_EXPOSURE = "data_exposure"
    INPUT_REFLECTION = "input_reflection"
    REDIRECT = "redirect"
    STATE_TRANSITION = "state_transition"
    INJECTION = "injection"
    OTHER = "other"


class HypothesisStatus(str, Enum):
    """The epistemic state the outcome history licenses.  Never ``confirmed``."""

    HYPOTHESIS = "hypothesis"
    SUPPORTED = "supported"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"
    BLOCKED = "blocked"


class OutcomeKind(str, Enum):
    """What one experiment established."""

    SAME = "same"
    DELTA = "delta"
    INCONCLUSIVE = "inconclusive"
    BLOCKED = "blocked"
    FAILED = "failed"


class NextStrategy(str, Enum):
    """What the next experiment should be, given an outcome.

    ``OBSERVE`` is the initial strategy (no outcome yet); the other five map
    one-to-one to ``OutcomeKind``.
    """

    OBSERVE = "observe"
    RETIRE = "retire"
    REPRODUCE = "reproduce"
    ALTERNATIVE = "alternative"
    REQUEST_AUTHORITY = "request_authority"
    REPAIR = "repair"


#: The fixed outcome -> strategy table.  It is a table rather than caller input
#: so an outcome cannot be answered by whichever strategy is convenient.
_OUTCOME_STRATEGY: Mapping[OutcomeKind, NextStrategy] = {
    OutcomeKind.SAME: NextStrategy.RETIRE,
    OutcomeKind.DELTA: NextStrategy.REPRODUCE,
    OutcomeKind.INCONCLUSIVE: NextStrategy.ALTERNATIVE,
    OutcomeKind.BLOCKED: NextStrategy.REQUEST_AUTHORITY,
    OutcomeKind.FAILED: NextStrategy.REPAIR,
}


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def _digest(value: Any, length: int = 16) -> str:
    return hashlib.sha256(
        _canonical(value).encode("utf-8")).hexdigest()[:length]


def _text(value: str, name: str, *, allow_empty: bool = False,
          max_len: int = MAX_TEXT) -> str:
    text = str(value or "").strip()
    if not text and not allow_empty:
        raise HypothesisLedgerError("%s must not be empty" % name)
    if len(text) > max_len:
        raise HypothesisLedgerError("%s exceeds %d characters" % (name, max_len))
    if text:
        _safe_text(text, name)
    return text


def _safe_text(value: str, name: str) -> str:
    """Free text in the ledger can never carry a credential or an overclaim."""
    from agent.secret_redaction import (
        contains_secret_assignment, redact_secrets)
    if contains_secret_assignment(value) or redact_secrets(value) != value:
        raise HypothesisLedgerError(
            "%s carries credential-shaped material; a ledger names references, "
            "never secrets" % name)
    lowered = value.strip().lower()
    if lowered.startswith(_PROMOTION_PREFIXES):
        raise HypothesisLedgerError(
            "%s attempts to promote itself; a hypothesis names a question, "
            "never a confirmed finding" % name)
    return value


def _opaque(value: str, name: str, *, allow_empty: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if allow_empty:
            return ""
        raise HypothesisLedgerError("%s must not be empty" % name)
    if not _TOKEN_RE.match(text):
        raise HypothesisLedgerError("%s is not an opaque reference" % name)
    return text


def _tuple_of_opaque(values: Sequence[str], name: str) -> Tuple[str, ...]:
    items = []
    for value in values or ():
        token = _opaque(value, name)
        if token not in items:
            items.append(token)
    return tuple(items)


def _dedup_key(value: str, name: str = "operation_fingerprint") -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if not _DEDUP_KEY_RE.match(text):
        raise HypothesisLedgerError(
            "%s must be a canonical opfp- or act- reference" % name)
    return text


def derive_hypothesis_id(*, program_id: str, claim: str,
                         family: str, capability_id: str) -> str:
    """The stable identity of the question, independent of its evidence."""
    return "hyp-" + _digest({
        "domain": _HYPOTHESIS_ID_DOMAIN,
        "program_id": str(program_id),
        "claim": str(claim).strip(),
        "family": str(family),
        "capability_id": str(capability_id),
    })


def derive_action_id(*, hypothesis_id: str, strategy: str,
                     capability_id: str, comparator: str = "") -> str:
    """The content-addressed identity of one proposed experiment."""
    return "act-" + _digest({
        "domain": _ACTION_ID_DOMAIN,
        "hypothesis_id": str(hypothesis_id),
        "strategy": str(strategy),
        "capability_id": str(capability_id),
        "comparator": str(comparator),
    })


@dataclass(frozen=True)
class NextAction:
    """What to do after one outcome.

    A ``NextAction`` is a plan, not a permission.  ``requires_authorization``
    is always true for a target-facing experiment; the planner copies the
    requirement forward and the canonical preparation path decides.
    """

    outcome: str
    strategy: str
    capability_id: str = ""
    comparator: str = ""
    rationale: str = ""
    max_requests: int = 1
    requires_authorization: bool = True

    def __post_init__(self) -> None:
        try:
            outcome = OutcomeKind(self.outcome)
        except ValueError:
            raise HypothesisLedgerError(
                "unsupported outcome: " + str(self.outcome))
        try:
            strategy = NextStrategy(self.strategy)
        except ValueError:
            raise HypothesisLedgerError(
                "unsupported next strategy: " + str(self.strategy))
        if strategy is not NextStrategy.OBSERVE and \
                strategy is not _OUTCOME_STRATEGY[outcome]:
            raise HypothesisLedgerError(
                "outcome %s is answered by strategy %s, not %s"
                % (outcome.value, _OUTCOME_STRATEGY[outcome].value,
                   strategy.value))
        if not isinstance(self.max_requests, int) or self.max_requests < 0:
            raise HypothesisLedgerError("max_requests must be non-negative")
        if strategy is NextStrategy.RETIRE and self.max_requests != 0:
            raise HypothesisLedgerError(
                "a retire action plans no request")
        if strategy in (NextStrategy.OBSERVE, NextStrategy.REPRODUCE,
                        NextStrategy.ALTERNATIVE) and self.max_requests < 1:
            raise HypothesisLedgerError(
                "an experimental action plans at least one request")
        object.__setattr__(self, "outcome", outcome.value)
        object.__setattr__(self, "strategy", strategy.value)
        if self.capability_id:
            object.__setattr__(
                self, "capability_id",
                _opaque(self.capability_id, "next-action capability_id"))
        if self.comparator:
            object.__setattr__(
                self, "comparator",
                _opaque(self.comparator, "next-action comparator"))
        object.__setattr__(self, "rationale",
                           _text(self.rationale, "next-action rationale",
                                 allow_empty=True, max_len=280))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "outcome": self.outcome,
            "strategy": self.strategy,
            "capability_id": self.capability_id,
            "comparator": self.comparator,
            "rationale": self.rationale,
            "max_requests": self.max_requests,
            "requires_authorization": self.requires_authorization,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "NextAction":
        return cls(
            outcome=str(data.get("outcome", "")),
            strategy=str(data.get("strategy", "")),
            capability_id=str(data.get("capability_id", "")),
            comparator=str(data.get("comparator", "")),
            rationale=str(data.get("rationale", "")),
            max_requests=int(data.get("max_requests", 1)),
            requires_authorization=bool(
                data.get("requires_authorization", True)))


def default_next_actions() -> Dict[str, NextAction]:
    """The honest default plan for each outcome.

    ``SAME`` retires the exact tested operation (negative knowledge) rather
    than re-running it.  ``DELTA`` asks for a second-context reproduction.
    ``INCONCLUSIVE`` asks for a genuinely different strategy, not a repeat.
    ``BLOCKED`` asks the operator for the missing authority.  ``FAILED`` asks
    for the cause to be repaired first.
    """
    return {
        OutcomeKind.SAME.value: NextAction(
            outcome=OutcomeKind.SAME.value,
            strategy=NextStrategy.RETIRE.value,
            rationale=("the exact operation was normalized-identical or "
                       "otherwise undifferentiated; re-running it is "
                       "negative knowledge, not a new experiment"),
            max_requests=0),
        OutcomeKind.DELTA.value: NextAction(
            outcome=OutcomeKind.DELTA.value,
            strategy=NextStrategy.REPRODUCE.value,
            comparator="independent_reproduction_v1",
            rationale=("a normalized difference licenses only a fresh "
                       "second-context reproduction under distinct "
                       "authorizations; the original evidence is never "
                       "reused as the reproduction"),
            max_requests=2),
        OutcomeKind.INCONCLUSIVE.value: NextAction(
            outcome=OutcomeKind.INCONCLUSIVE.value,
            strategy=NextStrategy.ALTERNATIVE.value,
            rationale=("the question went unanswered; repeating the same "
                       "operation cannot answer it, so the next experiment "
                       "must be a different capability, comparator or "
                       "principal context"),
            max_requests=1),
        OutcomeKind.BLOCKED.value: NextAction(
            outcome=OutcomeKind.BLOCKED.value,
            strategy=NextStrategy.REQUEST_AUTHORITY.value,
            rationale=("the experiment did not run for want of an authority, "
                       "precondition or test state; the operator must supply "
                       "it before any request"),
            max_requests=0),
        OutcomeKind.FAILED.value: NextAction(
            outcome=OutcomeKind.FAILED.value,
            strategy=NextStrategy.REPAIR.value,
            rationale=("an operation that produced no evidence is not a "
                       "result; the cause must be repaired before a retry"),
            max_requests=1),
    }


@dataclass(frozen=True)
class Precondition:
    """One condition the experiment assumes, with its tri-state state.

    ``None`` means UNKNOWN and is never treated as ``True``: it blocks the
    experiment and is named in the blocking reasons, exactly as Model 1's
    ``bbh-test-state-v1`` execution gate does.  A satisfied precondition must
    name the evidence that proved it.
    """

    name: str
    satisfied: Optional[bool] = None
    evidence_id: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _opaque(self.name, "precondition name"))
        if self.satisfied is not None and not isinstance(self.satisfied, bool):
            raise HypothesisLedgerError(
                "precondition %s is tri-state: True, False or None"
                % self.name)
        evidence = _opaque(self.evidence_id, "precondition evidence_id",
                           allow_empty=True)
        if self.satisfied is True and not evidence:
            raise HypothesisLedgerError(
                "a satisfied precondition requires the evidence that proved it")
        object.__setattr__(self, "evidence_id", evidence)
        object.__setattr__(self, "detail",
                           _text(self.detail, "precondition detail",
                                 allow_empty=True, max_len=280))

    @property
    def blocking(self) -> bool:
        return self.satisfied is not True

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "satisfied": self.satisfied,
                "evidence_id": self.evidence_id, "detail": self.detail}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Precondition":
        return cls(
            name=str(data.get("name", "")),
            satisfied=data.get("satisfied"),
            evidence_id=str(data.get("evidence_id", "")),
            detail=str(data.get("detail", "")))


@dataclass(frozen=True)
class OutcomeRecord:
    """One recorded experiment outcome, with the evidence it rests on."""

    outcome: str
    evidence_ids: Tuple[str, ...] = ()
    operation_fingerprint: str = ""
    comparator: str = ""
    observed_epoch: int = 0
    reason: str = ""

    def __post_init__(self) -> None:
        try:
            outcome = OutcomeKind(self.outcome)
        except ValueError:
            raise HypothesisLedgerError(
                "unsupported outcome: " + str(self.outcome))
        object.__setattr__(self, "outcome", outcome.value)
        evidence = _tuple_of_opaque(self.evidence_ids, "outcome evidence_id")
        object.__setattr__(self, "evidence_ids", evidence)
        object.__setattr__(
            self, "operation_fingerprint",
            _dedup_key(self.operation_fingerprint))
        comparator = str(self.comparator or "").strip()
        if comparator:
            comparator = _opaque(comparator, "outcome comparator")
        object.__setattr__(self, "comparator", comparator)
        if not isinstance(self.observed_epoch, int) or self.observed_epoch < 0:
            raise HypothesisLedgerError(
                "observed_epoch must be a non-negative integer")
        object.__setattr__(self, "reason",
                           _text(self.reason, "outcome reason",
                                 allow_empty=True, max_len=280))
        # A differential outcome without the evidence it rests on is prose.
        if outcome in (OutcomeKind.SAME, OutcomeKind.DELTA) and not evidence:
            raise HypothesisLedgerError(
                "a %s outcome requires the evidence references that "
                "established it" % outcome.value)

    @property
    def kind(self) -> OutcomeKind:
        return OutcomeKind(self.outcome)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "outcome": self.outcome,
            "evidence_ids": list(self.evidence_ids),
            "operation_fingerprint": self.operation_fingerprint,
            "comparator": self.comparator,
            "observed_epoch": self.observed_epoch,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OutcomeRecord":
        return cls(
            outcome=str(data.get("outcome", "")),
            evidence_ids=tuple(data.get("evidence_ids", ()) or ()),
            operation_fingerprint=str(
                data.get("operation_fingerprint", "")),
            comparator=str(data.get("comparator", "")),
            observed_epoch=int(data.get("observed_epoch", 0) or 0),
            reason=str(data.get("reason", "")))


@dataclass(frozen=True)
class HypothesisRecord:
    """One durable hypothesis question.  Evidence references, never bodies."""

    hypothesis_id: str
    program_id: str
    claim: str
    family: str
    capability_id: str
    supporting_evidence: Tuple[str, ...] = ()
    contradicting_evidence: Tuple[str, ...] = ()
    attestation_ids: Tuple[str, ...] = ()
    preconditions: Tuple[Precondition, ...] = ()
    missing_test_state: Tuple[str, ...] = ()
    alternative_explanations: Tuple[str, ...] = ()
    falsification_conditions: Tuple[str, ...] = ()
    information_gain: int = 1
    request_cost: int = 1
    authorization_requirements: Tuple[str, ...] = ()
    next_actions: Mapping[str, NextAction] = field(default_factory=dict)
    outcome_history: Tuple[OutcomeRecord, ...] = ()
    schema_version: str = RECORD_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if self.schema_version != RECORD_SCHEMA_VERSION:
            raise HypothesisLedgerError("hypothesis record schema mismatch")
        program = _opaque(self.program_id, "program_id")
        claim = _text(self.claim, "claim")
        try:
            family = HypothesisFamily(self.family)
        except ValueError:
            raise HypothesisLedgerError(
                "unsupported hypothesis family: " + str(self.family))
        capability = _opaque(self.capability_id, "capability_id")
        expected_id = derive_hypothesis_id(
            program_id=program, claim=claim, family=family.value,
            capability_id=capability)
        hypothesis_id = _opaque(self.hypothesis_id, "hypothesis_id") \
            if self.hypothesis_id else expected_id
        if hypothesis_id != expected_id:
            raise HypothesisLedgerError(
                "a hypothesis identity must be derived from its question, "
                "not assigned")
        if not isinstance(self.information_gain, int) or not (
                0 <= self.information_gain <= 5):
            raise HypothesisLedgerError(
                "information_gain is an ordinal from 0 to 5")
        if not isinstance(self.request_cost, int) or self.request_cost < 0:
            raise HypothesisLedgerError("request_cost must be non-negative")
        if self.request_cost == 0:
            raise HypothesisLedgerError(
                "a hypothesis that would cost no request is not an "
                "experiment; record it as an observation")
        if not self.falsification_conditions:
            raise HypothesisLedgerError(
                "a hypothesis must state what would falsify it")
        if not self.alternative_explanations:
            raise HypothesisLedgerError(
                "a hypothesis must state the alternative explanations a "
                "reviewer must rule out")

        object.__setattr__(self, "program_id", program)
        object.__setattr__(self, "claim", claim)
        object.__setattr__(self, "family", family.value)
        object.__setattr__(self, "capability_id", capability)
        object.__setattr__(self, "hypothesis_id", hypothesis_id)
        object.__setattr__(
            self, "supporting_evidence",
            _tuple_of_opaque(self.supporting_evidence, "supporting_evidence"))
        object.__setattr__(
            self, "contradicting_evidence",
            _tuple_of_opaque(self.contradicting_evidence,
                             "contradicting_evidence"))
        object.__setattr__(
            self, "attestation_ids",
            _tuple_of_opaque(self.attestation_ids, "attestation_id"))
        preconditions = tuple(self.preconditions)
        for item in preconditions:
            if not isinstance(item, Precondition):
                raise HypothesisLedgerError(
                    "preconditions are typed Precondition values")
        names = [item.name for item in preconditions]
        if len(set(names)) != len(names):
            raise HypothesisLedgerError("precondition names must be unique")
        object.__setattr__(self, "preconditions", preconditions)
        object.__setattr__(
            self, "missing_test_state",
            tuple(_text(item, "missing_test_state", max_len=160)
                  for item in self.missing_test_state))
        object.__setattr__(
            self, "alternative_explanations",
            tuple(_text(item, "alternative_explanation", max_len=280)
                  for item in self.alternative_explanations))
        object.__setattr__(
            self, "falsification_conditions",
            tuple(_text(item, "falsification_condition", max_len=280)
                  for item in self.falsification_conditions))
        object.__setattr__(
            self, "authorization_requirements",
            tuple(_text(item, "authorization_requirement", max_len=160)
                  for item in self.authorization_requirements))
        actions = self._coerced_actions()
        object.__setattr__(self, "next_actions", actions)
        outcomes = tuple(self.outcome_history)
        for item in outcomes:
            if not isinstance(item, OutcomeRecord):
                raise HypothesisLedgerError(
                    "outcome_history holds typed OutcomeRecord values")
        fingerprints = [item.operation_fingerprint for item in outcomes
                        if item.operation_fingerprint]
        if len(set(fingerprints)) != len(fingerprints):
            raise HypothesisLedgerError(
                "one hypothesis cannot record the same operation twice")
        object.__setattr__(self, "outcome_history", outcomes)

        status = self.status
        if status is HypothesisStatus.SUPPORTED and not self.supporting_evidence:
            raise HypothesisLedgerError(
                "a supported hypothesis requires its supporting evidence")
        if status is HypothesisStatus.REFUTED and not self.contradicting_evidence:
            raise HypothesisLedgerError(
                "a refuted hypothesis requires its contradicting evidence")

        material = self.material()
        computed = "hypfp-" + _digest({
            "domain": _FINGERPRINT_DOMAIN, "material": material})
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise HypothesisLedgerError(
                "hypothesis record fingerprint mismatch (tampered record)")

    def _coerced_actions(self) -> Dict[str, NextAction]:
        supplied = dict(self.next_actions or {})
        merged = default_next_actions()
        for key, action in supplied.items():
            if key not in merged:
                raise HypothesisLedgerError(
                    "unknown next-action outcome: " + str(key))
            if not isinstance(action, NextAction):
                raise HypothesisLedgerError(
                    "next_actions values are typed NextAction values")
            if action.outcome != key:
                raise HypothesisLedgerError(
                    "a next action is filed under its own outcome")
            merged[key] = action
        # An action may name a different capability than the record: the
        # "alternative" strategy after an inconclusive result exists precisely
        # to try another one.  The reference is validated as an opaque token
        # by NextAction; nothing here invents a capability.
        if merged[OutcomeKind.DELTA.value].comparator and not \
                merged[OutcomeKind.DELTA.value].capability_id:
            merged[OutcomeKind.DELTA.value] = replace(
                merged[OutcomeKind.DELTA.value],
                capability_id=self.capability_id)
        return {key: merged[key] for key in OUTCOME_ORDER}

    @property
    def status(self) -> HypothesisStatus:
        """Derived from the outcome history; never asserted by the caller."""
        if not self.outcome_history:
            return HypothesisStatus.HYPOTHESIS
        latest = self.outcome_history[-1]
        if latest.kind is OutcomeKind.DELTA:
            return HypothesisStatus.SUPPORTED
        if latest.kind is OutcomeKind.SAME:
            return HypothesisStatus.REFUTED
        if latest.kind is OutcomeKind.BLOCKED:
            return HypothesisStatus.BLOCKED
        if latest.kind is OutcomeKind.INCONCLUSIVE:
            return HypothesisStatus.INCONCLUSIVE
        # FAILED: the operation produced no evidence, so nothing is refuted.
        return HypothesisStatus.HYPOTHESIS

    @property
    def last_outcome(self) -> Optional[OutcomeRecord]:
        return self.outcome_history[-1] if self.outcome_history else None

    @property
    def tested_operation_fingerprints(self) -> Tuple[str, ...]:
        return tuple(item.operation_fingerprint
                     for item in self.outcome_history
                     if item.operation_fingerprint)

    def next_action(self) -> NextAction:
        """The plan for the current state (initial ``observe`` if none yet)."""
        if not self.outcome_history:
            return NextAction(
                outcome=OutcomeKind.INCONCLUSIVE.value,
                strategy=NextStrategy.OBSERVE.value,
                capability_id=self.capability_id,
                rationale=("the first experiment: observe the declared "
                           "capability under an exact approval"),
                max_requests=1)
        return self.next_actions[self.last_outcome.outcome]

    def blocking_preconditions(self) -> Tuple[str, ...]:
        reasons = []
        for item in self.preconditions:
            if item.satisfied is False:
                reasons.append("precondition %s is false%s"
                               % (item.name,
                                  (": " + item.detail) if item.detail else ""))
            elif item.satisfied is None:
                reasons.append("precondition %s is unknown" % item.name)
        return tuple(reasons)

    def with_outcome(self, outcome: OutcomeRecord) -> "HypothesisRecord":
        """A new revision that folds the outcome and its evidence in."""
        supporting = list(self.supporting_evidence)
        contradicting = list(self.contradicting_evidence)
        if outcome.kind is OutcomeKind.DELTA:
            for evidence in outcome.evidence_ids:
                if evidence not in supporting:
                    supporting.append(evidence)
        elif outcome.kind is OutcomeKind.SAME:
            for evidence in outcome.evidence_ids:
                if evidence not in contradicting:
                    contradicting.append(evidence)
        return replace(
            self,
            supporting_evidence=tuple(supporting),
            contradicting_evidence=tuple(contradicting),
            outcome_history=self.outcome_history + (outcome,),
            fingerprint="",
        )

    def to_reference(self) -> Any:
        """Publish Model 2's ``bbh-hypothesis-ref-v1`` view.

        A ``supported``/``refuted`` reference requires the semantic attestation
        ids the contract demands.  Without them the ledger answers
        ``inconclusive``: a claim is not downgraded silently, it is published
        as what the contract can carry.
        """
        from agent.semantic_contracts import (
            HypothesisReference, HypothesisStatus as ContractStatus)
        status = self.status
        if status in (HypothesisStatus.SUPPORTED, HypothesisStatus.REFUTED) \
                and not self.attestation_ids:
            status = HypothesisStatus.INCONCLUSIVE
        mapping = {
            HypothesisStatus.HYPOTHESIS: ContractStatus.HYPOTHESIS,
            HypothesisStatus.SUPPORTED: ContractStatus.SUPPORTED,
            HypothesisStatus.REFUTED: ContractStatus.REFUTED,
            HypothesisStatus.INCONCLUSIVE: ContractStatus.INCONCLUSIVE,
            HypothesisStatus.BLOCKED: ContractStatus.INCONCLUSIVE,
        }
        evidence: Tuple[str, ...] = ()
        if status is HypothesisStatus.SUPPORTED:
            evidence = self.supporting_evidence
        elif status is HypothesisStatus.REFUTED:
            evidence = self.contradicting_evidence
        else:
            evidence = tuple(dict.fromkeys(
                self.supporting_evidence + self.contradicting_evidence))
        return HypothesisReference(
            hypothesis_id=self.hypothesis_id,
            claim=self.claim,
            capability_id=self.capability_id,
            supporting_evidence=evidence,
            attestation_ids=self.attestation_ids,
            status=mapping[status])

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "hypothesis_id": self.hypothesis_id,
            "program_id": self.program_id,
            "claim": self.claim,
            "family": self.family,
            "capability_id": self.capability_id,
            "supporting_evidence": list(self.supporting_evidence),
            "contradicting_evidence": list(self.contradicting_evidence),
            "attestation_ids": list(self.attestation_ids),
            "preconditions": [item.to_dict() for item in self.preconditions],
            "missing_test_state": list(self.missing_test_state),
            "alternative_explanations": list(self.alternative_explanations),
            "falsification_conditions": list(self.falsification_conditions),
            "information_gain": self.information_gain,
            "request_cost": self.request_cost,
            "authorization_requirements": list(
                self.authorization_requirements),
            "next_actions": {key: self.next_actions[key].to_dict()
                             for key in OUTCOME_ORDER},
            "outcome_history": [item.to_dict()
                                for item in self.outcome_history],
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "HypothesisRecord":
        actions = {
            str(key): (value if isinstance(value, NextAction)
                       else NextAction.from_dict(value))
            for key, value in (data.get("next_actions") or {}).items()}
        return cls(
            hypothesis_id=str(data.get("hypothesis_id", "")),
            program_id=str(data.get("program_id", "")),
            claim=str(data.get("claim", "")),
            family=str(data.get("family", "")),
            capability_id=str(data.get("capability_id", "")),
            supporting_evidence=tuple(data.get("supporting_evidence", ()) or ()),
            contradicting_evidence=tuple(
                data.get("contradicting_evidence", ()) or ()),
            attestation_ids=tuple(data.get("attestation_ids", ()) or ()),
            preconditions=tuple(
                item if isinstance(item, Precondition)
                else Precondition.from_dict(item)
                for item in data.get("preconditions", ()) or ()),
            missing_test_state=tuple(
                data.get("missing_test_state", ()) or ()),
            alternative_explanations=tuple(
                data.get("alternative_explanations", ()) or ()),
            falsification_conditions=tuple(
                data.get("falsification_conditions", ()) or ()),
            information_gain=int(data.get("information_gain", 1)),
            request_cost=int(data.get("request_cost", 1)),
            authorization_requirements=tuple(
                data.get("authorization_requirements", ()) or ()),
            next_actions=actions,
            outcome_history=tuple(
                item if isinstance(item, OutcomeRecord)
                else OutcomeRecord.from_dict(item)
                for item in data.get("outcome_history", ()) or ()),
            schema_version=str(data.get("schema_version",
                                        RECORD_SCHEMA_VERSION)),
            fingerprint=str(data.get("fingerprint", "")))


class HypothesisLedger:
    """The durable ledger.  Mutations are atomic and reload-verifiable."""

    FILE_NAME = "hypothesis_ledger.json"

    def __init__(self, root: Path):
        self.root = Path(root)
        self._records: Dict[str, HypothesisRecord] = {}
        self._executed: Dict[str, Dict[str, str]] = {}
        self._loaded = False

    # ------------------------------------------------------------ persistence

    @property
    def path(self) -> Path:
        return self.root / self.FILE_NAME

    @classmethod
    def load(cls, root: Path) -> "HypothesisLedger":
        ledger = cls(root)
        path = ledger.path
        if not path.exists():
            ledger._loaded = True
            return ledger
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise HypothesisLedgerError(
                "the hypothesis ledger is unreadable: %s" % error)
        if not isinstance(payload, Mapping) or payload.get(
                "schema_version") != LEDGER_SCHEMA_VERSION:
            raise HypothesisLedgerError(
                "the hypothesis ledger names no supported schema")
        material = {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "records": payload.get("records") or [],
            "executed_operations": payload.get("executed_operations") or {},
        }
        expected = "ledgerfp-" + _digest({
            "domain": _FINGERPRINT_DOMAIN, "material": material})
        if str(payload.get("fingerprint", "")) != expected:
            raise HypothesisLedgerError(
                "hypothesis ledger fingerprint mismatch (tampered document)")
        for raw in material["records"]:
            record = HypothesisRecord.from_dict(raw)
            existing = ledger._records.get(record.hypothesis_id)
            if existing is not None and existing.fingerprint != \
                    record.fingerprint:
                raise HypothesisLedgerError(
                    "two revisions of one hypothesis disagree inside one "
                    "ledger document")
            ledger._records[record.hypothesis_id] = record
        ledger._executed = {
            str(key): {str(k): str(v) for k, v in dict(value).items()}
            for key, value in material["executed_operations"].items()}
        # The executed-operation index and the outcome histories are two views
        # of one fact; a document where they disagree is corrupt, not
        # authoritative.  This catches a partial write or a hand edit that
        # preserved the document fingerprint but broke the invariant.
        for key, entry in ledger._executed.items():
            record = ledger._records.get(entry.get("hypothesis_id", ""))
            if record is None:
                raise HypothesisLedgerError(
                    "the ledger records operation %s for no hypothesis" % key)
            if not any(outcome.operation_fingerprint == key
                       for outcome in record.outcome_history):
                raise HypothesisLedgerError(
                    "the ledger records operation %s without its outcome" % key)
        for record in ledger._records.values():
            for outcome in record.outcome_history:
                if outcome.operation_fingerprint and \
                        outcome.operation_fingerprint not in ledger._executed:
                    raise HypothesisLedgerError(
                        "an outcome names operation %s that the ledger does "
                        "not record as executed"
                        % outcome.operation_fingerprint)
        ledger._loaded = True
        return ledger

    def save(self) -> Path:
        material = {
            "schema_version": LEDGER_SCHEMA_VERSION,
            "records": [self._records[key].to_dict()
                        for key in sorted(self._records)],
            "executed_operations": {
                key: self._executed[key] for key in sorted(self._executed)},
        }
        document = dict(material)
        document["fingerprint"] = "ledgerfp-" + _digest({
            "domain": _FINGERPRINT_DOMAIN, "material": material})
        self.root.mkdir(parents=True, exist_ok=True)
        handle, tmp_name = tempfile.mkstemp(
            dir=str(self.root), prefix=".hypothesis-ledger-")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(json.dumps(
                    document, indent=2, sort_keys=True).encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return self.path

    # ----------------------------------------------------------------- reads

    def __len__(self) -> int:
        return len(self._records)

    def get(self, hypothesis_id: str) -> Optional[HypothesisRecord]:
        return self._records.get(str(hypothesis_id))

    def records(self) -> Tuple[HypothesisRecord, ...]:
        return tuple(self._records[key] for key in sorted(self._records))

    def executed_operations(self) -> Mapping[str, Mapping[str, str]]:
        return {key: dict(value) for key, value in self._executed.items()}

    def is_executed(self, dedup_key: str) -> bool:
        return bool(dedup_key) and str(dedup_key) in self._executed

    def outcome_for(self, dedup_key: str) -> Optional[OutcomeRecord]:
        entry = self._executed.get(str(dedup_key))
        if not entry:
            return None
        record = self._records.get(entry.get("hypothesis_id", ""))
        if record is None:
            return None
        for outcome in record.outcome_history:
            if outcome.operation_fingerprint == dedup_key:
                return outcome
        return None

    # -------------------------------------------------------------- mutations

    def add(self, record: HypothesisRecord) -> HypothesisRecord:
        """Insert or revise one hypothesis.

        The derived identity names the *question*; a revision may add evidence
        and outcomes but may not change the question.  A revision that would
        rewrite claim/family/capability is a collision, not an update.
        """
        if not isinstance(record, HypothesisRecord):
            raise HypothesisLedgerError(
                "the ledger stores typed HypothesisRecord values")
        existing = self._records.get(record.hypothesis_id)
        if existing is not None:
            immutable = ("program_id", "claim", "family", "capability_id")
            for name in immutable:
                if getattr(existing, name) != getattr(record, name):
                    raise HypothesisLedgerError(
                        "hypothesis %s already exists with a different %s"
                        % (record.hypothesis_id, name))
            if record.fingerprint == existing.fingerprint:
                return existing
            # The history is append-only: a revision may add outcomes and
            # evidence, never drop or rewrite what an earlier revision
            # recorded.  Otherwise an older record re-added could erase the
            # negative knowledge a restart depends on.
            if record.outcome_history[:len(existing.outcome_history)] != \
                    existing.outcome_history:
                raise HypothesisLedgerError(
                    "hypothesis %s: an append-only history cannot drop or "
                    "rewrite a recorded outcome" % record.hypothesis_id)
            for name in ("supporting_evidence", "contradicting_evidence",
                         "attestation_ids"):
                previous = set(getattr(existing, name))
                current = set(getattr(record, name))
                if not previous <= current:
                    raise HypothesisLedgerError(
                        "hypothesis %s: a revision cannot drop %s"
                        % (record.hypothesis_id, name))
            # A revision may only extend evidence and outcomes.
            for outcome in record.outcome_history:
                if outcome.operation_fingerprint and \
                        outcome.operation_fingerprint in self._executed:
                    owner = self._executed[
                        outcome.operation_fingerprint].get("hypothesis_id")
                    if owner != record.hypothesis_id:
                        raise HypothesisLedgerError(
                            "operation %s is already recorded under another "
                            "hypothesis" % outcome.operation_fingerprint)
        self._records[record.hypothesis_id] = record
        for outcome in record.outcome_history:
            if outcome.operation_fingerprint:
                self._executed[outcome.operation_fingerprint] = {
                    "hypothesis_id": record.hypothesis_id,
                    "outcome": outcome.outcome,
                }
        self.save()
        return record

    def record_outcome(self, hypothesis_id: str,
                       outcome: OutcomeRecord) -> HypothesisRecord:
        """Append one outcome exactly once.

        An operation fingerprint that has already run is refused, for this
        hypothesis and for every other: the ledger is the duplicate-prevention
        key, so a restart re-derives instead of re-executing.
        """
        if not isinstance(outcome, OutcomeRecord):
            raise HypothesisLedgerError(
                "record_outcome takes a typed OutcomeRecord")
        record = self._records.get(str(hypothesis_id))
        if record is None:
            raise HypothesisLedgerError(
                "unknown hypothesis: " + str(hypothesis_id))
        key = outcome.operation_fingerprint
        if key:
            existing = self._executed.get(key)
            if existing is not None:
                raise HypothesisLedgerError(
                    "operation %s already ran under hypothesis %s; an "
                    "operation is recorded once"
                    % (key, existing.get("hypothesis_id", "")))
        revised = record.with_outcome(outcome)
        self._records[revised.hypothesis_id] = revised
        if key:
            self._executed[key] = {
                "hypothesis_id": revised.hypothesis_id,
                "outcome": outcome.outcome,
            }
        self.save()
        return revised
