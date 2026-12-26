"""The adaptive campaign scheduler: one durable loop over a campaign plan.

This is the layer that turns a plan (``agent.campaign_planner``) into
autonomous research across assets.  It runs a *bounded, durable, resumable*
loop:

1. pick the next eligible asset and its best-supported unscheduled action;
2. check the deterministic gates -- the plan's policy-derived budget, the
   per-asset rate limit, the global stop (these only ever refuse work);
3. run the action through an injected collaborator appropriate to its
   execution class (offline research, preparation, or the existing
   operator-gated execution path);
4. normalize the result into a durable observation, update the asset's
   coverage state and the campaign's knowledge;
5. continue across assets -- an action waiting for input or approval never
   blocks independent offline work on other assets;
6. rebuild the campaign-wide candidate chains after significant
   observations;
7. settle, stop or continue as the selected campaign mode dictates.

What this scheduler is **not**:

* it has **no transport, no request runner and no way to mint an
  authorization envelope**.  Every real effect comes from an injected
  collaborator -- the same separation ``agent.research_campaign`` uses.  In
  production those collaborators are the existing campaign preparation
  service, the existing operator input store and the existing Phase 31
  caller-side driver; in tests they are deterministic fakes;
* it is **not a second orchestration engine**: it consumes the existing
  campaign manager and the existing approval/envelope machinery and adds no
  gate of its own that could weaken one;
* it never promotes work into a higher execution class on its own: an
  action that needs an operator input or an approval stays parked while
  independent offline work continues elsewhere.

Honesty rules enforced here:

* a negative or inconclusive result is preserved as evidence of what was
  attempted and observed, and is never written as proof that a
  vulnerability does not exist;
* a completed asset records what was assessed and what remains unknown;
* a finding is confirmed only by an executed step's own classification --
  the scheduler never upgrades a hypothesis itself;
* an approval is bound to the exact operation fingerprint; a stale or
  mismatched approval is refused;
* a scope/policy block stays blocked: it is never retried differently.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import json
import os
import tempfile
import threading
import time
from enum import Enum
from pathlib import Path
from agent.campaign_identity import campaign_child_path, validate_campaign_id
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

# Imported at module level because every event append and every principal's
# execution reaches them; a local import inside the hot loop would be a
# per-iteration cost for no isolation benefit.
from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.principal_differential import (
    second_principal_reference_from_requests)

SCHEDULER_SCHEMA_VERSION = "bbh-campaign-scheduler-v1"

#: The minimum interval between local-model suggestion calls, per campaign.
#: The 3B local model needs ~75s for a full JSON reply and the suggestion
#: runs inside the operator's approve/resume request path; the durable
#: cooldown keeps one approval from blocking the GUI for minutes.
_MODEL_SUGGESTION_COOLDOWN = 120.0

#: The selection_factors keys the evidence-driven derivation passes write:
#: behavioral follow-ups, differential pairs, reflection-context markers,
#: and the follow-up pass's evidence-/URL-provenance validations.  An
#: action carrying one of these was derived FROM the campaign's own
#: retained evidence, and selection prefers it over the asset's remaining
#: first-pass actions -- the observation that motivated the follow-up is
#: the reason to run it now, not after every unrelated first-pass action.
#: Asset order stays plan order: this is a within-asset evidence
#: preference, not a re-ranking of coverage.
_EVIDENCE_DERIVED_SELECTION_FACTORS = (
    "behavioral_follow_up", "differential_pair", "reflection_context",
    "evidence_input_provenance", "url_surface_provenance")


def _is_evidence_derived(action: Mapping[str, Any]) -> bool:
    """True when the action was derived from the campaign's own evidence."""
    factors = action.get("selection_factors")
    if not isinstance(factors, Mapping):
        return False
    return any(key in factors for key in _EVIDENCE_DERIVED_SELECTION_FACTORS)


_SELECTION_REASON_PLAN_ORDER = ("highest-priority unscheduled action for "
                                "the next eligible asset in plan order")


# ---------------------------------------------------------------------------
# Coverage, failure and status vocabularies
# ---------------------------------------------------------------------------


class CoverageState(str, Enum):
    """Every state an eligible asset can be in during a campaign."""

    NOT_ASSESSED = "not_assessed"
    PLANNED = "planned"
    READY = "ready"
    RUNNING = "running"
    WAITING_INPUT = "waiting_for_input"
    WAITING_APPROVAL = "waiting_for_approval"
    PARTIALLY_ASSESSED = "partially_assessed"
    ASSESSED_NO_SUPPORTED_FINDING = "assessed_no_supported_finding"
    # The honest "we ran the tests and they did not answer the question".  It
    # is deliberately NOT the same state as ASSESSED_NO_SUPPORTED_FINDING:
    # that one claims a conclusion, this one admits there isn't one.  The
    # live Logitech campaign reached 36/36 ASSESSED_NO_SUPPORTED_FINDING
    # with zero retained evidence and 36 inconclusive observations, which is
    # the exact translation the operator's Phase 9 forbids.
    TESTED_INCONCLUSIVE = "tested_inconclusive"
    CANDIDATE_REQUIRES_EVIDENCE = "candidate_finding_requires_more_evidence"
    CONFIRMED_FINDING = "confirmed_finding"
    BLOCKED_SCOPE_POLICY = "blocked_scope_or_policy"
    DEFERRED_BUDGET = "deferred_budget_or_resource"
    FAILED_OPERATIONALLY = "failed_operationally"
    COMPLETED = "completed"


class FailureClass(str, Enum):
    """How a step failed.  A policy violation is never retried differently."""

    TRANSIENT = "transient"
    NON_RETRYABLE_OPERATIONAL = "non_retryable_operational"
    MISSING_CONFIGURATION = "missing_configuration"
    AWAITING_OPERATOR_INPUT = "awaiting_operator_input"
    AWAITING_APPROVAL = "awaiting_approval"
    SCOPE_OR_POLICY_BLOCKED = "scope_or_policy_blocked"
    AUTHORIZATION_INVALID_OR_STALE = "authorization_invalid_or_stale"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"
    INTERNAL_SOFTWARE_DEFECT = "internal_software_defect"


class CampaignStatus(str, Enum):
    """The campaign's own status.  Waiting states are deliberately not
    terminal: the campaign resumes from its checkpoint when the operator
    answers."""

    RUNNING = "running"
    AWAITING_INPUT = "awaiting_input"
    AWAITING_APPROVAL = "awaiting_approval"
    PAUSED = "paused"
    STOPPED = "stopped"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    BUDGET_EXHAUSTED = "budget_exhausted"


_TERMINAL_STATUSES = frozenset({
    CampaignStatus.STOPPED.value, CampaignStatus.COMPLETED.value,
    CampaignStatus.BLOCKED.value, CampaignStatus.BUDGET_EXHAUSTED.value})

#: How many recent events the DURABLE STATE keeps in memory.
#:
#: ``state.events`` is a recent-activity window, not the audit trail -- the
#: authoritative record is the append-only journal
#: (:class:`agent.campaign_journal.CampaignJournal`), which is where every
#: event goes at the moment it is recorded.  The only reader of the in-state
#: list already used this 64-entry convention (``_blocked_plan_superseded``
#: carries ``tuple(existing.events)[-64:]``), and no consumer outside the
#: scheduler reads ``state.events`` at all.
#:
#: The window was never enforced on the running path, so it grew instead: the
#: live ``camp-comprehensive-e02551cca4b5`` reached 132,933 events / 56.8 MB
#: inside a 108.9 MB ``state.json`` across 44,158 iterations, of which 84,000
#: were ``iteration`` / ``rate_limited_approved`` / ``resumable_park_pending``
#: records of a spin that issued no request.  ``state.json`` is rewritten
#: whole on every iteration, so each of those events was re-serialized into
#: the file on every pass thereafter.
EVENT_WINDOW = 64

#: Coverage states that end an asset's participation in this campaign.
#: ``CONFIRMED_FINDING`` is deliberately absent: a confirmed finding does
#: not stop the asset's remaining planned capabilities in coverage and
#: chain-discovery modes -- the finding is recorded and the rest of the
#: plan still runs.
_TERMINAL_COVERAGE = frozenset({
    CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value,
    CoverageState.BLOCKED_SCOPE_POLICY.value,
    CoverageState.COMPLETED.value,
})

#: Coverage states that park an asset until the operator acts.
_PARKED_COVERAGE = frozenset({
    CoverageState.WAITING_INPUT.value,
    CoverageState.WAITING_APPROVAL.value,
})

_KNOWN_MODES = frozenset({"discovery", "coverage", "chain_discovery",
                          "comprehensive", "evidence_discovery",
                          "browser_discovery"})


# ---------------------------------------------------------------------------
# Durable records
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Observation:
    """One normalized research observation, with its provenance."""

    observation_id: str
    asset: str
    capability_id: str
    kind: str                       # observation | hypothesis | negative |
                                    # inconclusive | finding_candidate |
                                    # confirmed_finding
    statement: str
    provenance: str
    confidence: str                 # observed | derived | hypothesis
    request_cost: int = 0
    detail: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"observation_id": self.observation_id,
                "asset": self.asset, "capability_id": self.capability_id,
                "kind": self.kind, "statement": self.statement,
                "provenance": self.provenance,
                "confidence": self.confidence,
                "request_cost": self.request_cost,
                "detail": dict(self.detail)}


@dataclasses.dataclass
class AssetCoverage:
    """One asset's durable coverage record."""

    asset: str
    state: str = CoverageState.NOT_ASSESSED.value
    capabilities_assessed: Tuple[str, ...] = ()
    requests_spent: int = 0
    observations: Tuple[str, ...] = ()
    findings: Tuple[str, ...] = ()
    last_outcome: str = ""
    failure_class: str = ""
    waiting_on: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"asset": self.asset, "state": self.state,
                "capabilities_assessed": list(self.capabilities_assessed),
                "requests_spent": self.requests_spent,
                "observations": list(self.observations),
                "findings": list(self.findings),
                "last_outcome": self.last_outcome,
                "failure_class": self.failure_class,
                "waiting_on": self.waiting_on, "note": self.note}


@dataclasses.dataclass
class SchedulerState:
    """The whole durable campaign state -- one JSON document."""

    campaign_id: str
    program_id: str
    mode: str
    status: str = CampaignStatus.RUNNING.value
    started_utc: str = ""
    updated_utc: str = ""
    plan: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    coverage: Tuple[AssetCoverage, ...] = ()
    observations: Tuple[Observation, ...] = ()
    hypotheses: Tuple[Mapping[str, Any], ...] = ()
    chains: Tuple[Mapping[str, Any], ...] = ()
    #: The discovery layer's durable record: candidate edges, their
    #: deterministic validations, the follow-ups they justify, and the
    #: transitions they could not validate.
    candidate_edges: Tuple[Mapping[str, Any], ...] = ()
    edge_validations: Tuple[Mapping[str, Any], ...] = ()
    follow_up_proposals: Tuple[Mapping[str, Any], ...] = ()
    unresolved_transitions: Tuple[Mapping[str, Any], ...] = ()
    differential_results: Tuple[Mapping[str, Any], ...] = ()
    differential_summary: Mapping[str, Any] = dataclasses.field(
        default_factory=dict)
    #: The behavioral follow-up derivation's durable summary: what the
    #: retained derived evidence named, per asset, and what was derived.
    behavioral_summary: Mapping[str, Any] = dataclasses.field(
        default_factory=dict)
    input_requests: Tuple[Mapping[str, Any], ...] = ()
    approvals: Tuple[Mapping[str, Any], ...] = ()
    budgets: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    #: The recent-event window, NOT the audit trail.  Everything recorded
    #: here is also appended to the campaign's durable journal
    #: (``agent.campaign_journal.CampaignJournal``); this tuple exists so a
    #: running campaign can report what just happened without re-reading a
    #: file.  It is bounded to ``EVENT_WINDOW`` entries by ``_record``.
    events: Tuple[Mapping[str, Any], ...] = ()
    #: True once a state file carrying more than ``EVENT_WINDOW`` events was
    #: compacted on load, because the journal backed the trim.  Recorded so
    #: the recovery is visible in the state rather than silent.
    events_compacted: bool = False
    #: The operation identities already executed or refused in this
    #: campaign.  An identity collapses equivalent repeats (see
    #: ``agent.campaign_planner.operation_identity``) and keeps genuinely
    #: distinct operations schedulable.
    attempts: Tuple[str, ...] = ()
    #: The operations parked on the operator, one record each:
    #: ``{opid, asset, capability_id, waiting_on, kind}``.  Parking is
    #: per-operation, so an operation waiting for an input or an approval
    #: never blocks its asset's other, distinct operations.
    parked: Tuple[Mapping[str, Any], ...] = ()
    #: Candidate findings: a demonstrated chain plus the exact recipe an
    #: independent party re-runs, and the evidence it came from.  A candidate
    #: is NEVER a verified vulnerability -- ``independently_validated`` starts
    #: False and only a separate reproduction pass writes it.
    candidate_findings: Tuple[Mapping[str, Any], ...] = ()
    #: Operator intent and real second-pass execution records.  These are
    #: append-only and bound by finding/recipe digest, never by a simulator's
    #: plan id.  A pending request creates no authority; only an operator's
    #: distinct second context can advance it through the real driver.
    verification_requests: Tuple[Mapping[str, Any], ...] = ()
    verification_outcomes: Tuple[Mapping[str, Any], ...] = ()
    #: Why the campaign is paused: ``operator`` (the operator's explicit
    #: pause -- a supervisor pass must never override it) or
    #: ``rate_window`` (a transport window deferral -- the supervisor
    #: resumes it when the window passes).  Empty when not paused.
    paused_by: str = ""
    #: ``"asset|capability"`` -> requests spent, so the capability
    #: contract's own ceiling is enforced per asset.
    capability_requests: Mapping[str, int] = dataclasses.field(
        default_factory=dict)
    last_request_at: Mapping[str, float] = dataclasses.field(
        default_factory=dict)
    #: The monotonic clock values of the campaign's actual requests, in
    #: order, pruned to the rate window.  This is the GLOBAL policy rate's
    #: evidence: ``requests_per_window`` bounds the requests per
    #: ``window_seconds`` across ALL assets, not per asset.
    request_times: Tuple[float, ...] = ()
    #: ``"{asset}|{capability_id}"`` -> the clock value at which a
    #: rate-limited action may be scheduled again.  Durable so a restart
    #: honours the same window rather than re-trying early.
    rate_deferred: Mapping[str, float] = dataclasses.field(
        default_factory=dict)
    terminal_reason: str = ""
    iterations: int = 0
    #: Multi-class protocol projections.  Empty for legacy campaigns; the
    #: unified protocol persists per-family progress and Stage-B checkpoints
    #: alongside, never instead of, the authoritative observations above.
    family_coverage: Tuple[Mapping[str, Any], ...] = ()
    research_state: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        # A request id is the durable identity of one operator question, so
        # an exact duplicate id is one question.  Older state files could
        # contain two rows for the same principal input; normalization here
        # makes every consumer (GUI, terminal summary, recovery) see one.
        if self.input_requests:
            unique: list = []
            by_id: dict = {}
            for position, request in enumerate(self.input_requests):
                value = dict(request)
                request_id = str(value.get("request_id", "") or "")
                if not request_id:
                    unique.append(value)
                    continue
                position = by_id.get(request_id)
                if position is None:
                    by_id[request_id] = len(unique)
                    unique.append(value)
                elif str(unique[position].get("status", "")) == "pending" \
                        and str(value.get("status", "")) != "pending":
                    unique[position] = value
            self.input_requests = tuple(unique)
        if str(self.plan.get("research_protocol", "")) != "multi-class-v1":
            return
        from agent.multi_class_research import (
            initial_family_coverage, initial_research_state)
        if not self.family_coverage:
            self.family_coverage = initial_family_coverage(self.plan)
        if not self.research_state:
            self.research_state = initial_research_state(self.plan)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEDULER_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "program_id": self.program_id,
            "mode": self.mode,
            "status": self.status,
            "started_utc": self.started_utc,
            "updated_utc": self.updated_utc,
            "plan": dict(self.plan),
            "coverage": [c.to_dict() for c in self.coverage],
            "observations": [o.to_dict() for o in self.observations],
            "hypotheses": [dict(h) for h in self.hypotheses],
            "chains": [dict(c) for c in self.chains],
            # from_dict reads candidate_findings and the report writer emits
            # them; omitting the key here dropped every derived candidate at
            # the next persist/reload.  Keep the roundtrip symmetric.
            "candidate_findings": [dict(f) for f in self.candidate_findings],
            "verification_requests": [dict(r) for r in
                                      self.verification_requests],
            "verification_outcomes": [dict(o) for o in
                                      self.verification_outcomes],
            "candidate_edges": [dict(e) for e in self.candidate_edges],
            "edge_validations": [dict(v) for v in self.edge_validations],
            "follow_up_proposals": [dict(p) for p in
                                    self.follow_up_proposals],
            "differential_results": [dict(d) for d in
                                     self.differential_results],
            "differential_summary": dict(self.differential_summary),
            "behavioral_summary": dict(self.behavioral_summary),
            "unresolved_transitions": [dict(u) for u in
                                       self.unresolved_transitions],
            "input_requests": [dict(r) for r in self.input_requests],
            "approvals": [dict(a) for a in self.approvals],
            "budgets": dict(self.budgets),
            "events": [dict(e) for e in self.events],
            "events_compacted": bool(self.events_compacted),
            "attempts": list(self.attempts),
            "parked": [dict(p) for p in self.parked],
            "paused_by": self.paused_by,
            "capability_requests": dict(self.capability_requests),
            "last_request_at": dict(self.last_request_at),
            "request_times": [float(t) for t in self.request_times],
            "rate_deferred": dict(self.rate_deferred),
            "terminal_reason": self.terminal_reason,
            "iterations": self.iterations,
            "family_coverage": [dict(v) for v in self.family_coverage],
            "research_state": dict(self.research_state),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "SchedulerState":
        if str(payload.get("schema_version", "")) != SCHEDULER_SCHEMA_VERSION:
            raise ValueError("not a scheduler state record")
        return cls(
            campaign_id=str(payload.get("campaign_id", "")),
            program_id=str(payload.get("program_id", "")),
            mode=str(payload.get("mode", "")),
            status=str(payload.get("status",
                                   CampaignStatus.RUNNING.value)),
            started_utc=str(payload.get("started_utc", "")),
            updated_utc=str(payload.get("updated_utc", "")),
            plan=dict(payload.get("plan") or {}),
            coverage=tuple(AssetCoverage(
                asset=str(c.get("asset", "")),
                state=str(c.get("state", CoverageState.NOT_ASSESSED.value)),
                capabilities_assessed=tuple(
                    str(x) for x in c.get("capabilities_assessed") or ()),
                requests_spent=int(c.get("requests_spent", 0) or 0),
                observations=tuple(str(x) for x in c.get("observations") or ()),
                findings=tuple(str(x) for x in c.get("findings") or ()),
                last_outcome=str(c.get("last_outcome", "")),
                failure_class=str(c.get("failure_class", "")),
                waiting_on=str(c.get("waiting_on", "")),
                note=str(c.get("note", "")))
                for c in payload.get("coverage") or ()),
            observations=tuple(Observation(
                observation_id=str(o.get("observation_id", "")),
                asset=str(o.get("asset", "")),
                capability_id=str(o.get("capability_id", "")),
                kind=str(o.get("kind", "observation")),
                statement=str(o.get("statement", "")),
                provenance=str(o.get("provenance", "")),
                confidence=str(o.get("confidence", "derived")),
                request_cost=int(o.get("request_cost", 0) or 0),
                detail=dict(o.get("detail") or {}))
                for o in payload.get("observations") or ()),
            hypotheses=tuple(dict(h) for h in payload.get("hypotheses") or ()),
            chains=tuple(dict(c) for c in payload.get("chains") or ()),
            candidate_edges=tuple(dict(e) for e in
                                  payload.get("candidate_edges") or ()),
            edge_validations=tuple(dict(v) for v in
                                   payload.get("edge_validations") or ()),
            follow_up_proposals=tuple(dict(p) for p in
                                      payload.get("follow_up_proposals")
                                      or ()),
            differential_results=tuple(dict(d) for d in
                                       payload.get(
                                           "differential_results")
                                       or ()),
            differential_summary=dict(
                payload.get("differential_summary") or {}),
            behavioral_summary=dict(
                payload.get("behavioral_summary") or {}),
            unresolved_transitions=tuple(dict(u) for u in
                                         payload.get(
                                             "unresolved_transitions")
                                         or ()),
            input_requests=tuple(dict(r) for r in
                                 payload.get("input_requests") or ()),
            approvals=tuple(dict(a) for a in payload.get("approvals") or ()),
            budgets=dict(payload.get("budgets") or {}),
            candidate_findings=tuple(dict(f) for f in
                                     payload.get("candidate_findings") or ()),
            verification_requests=tuple(
                dict(r) for r in payload.get("verification_requests") or ()),
            verification_outcomes=tuple(
                dict(o) for o in payload.get("verification_outcomes") or ()),
            events=tuple(dict(e) for e in payload.get("events") or ()),
            events_compacted=bool(payload.get("events_compacted", False)),
            attempts=tuple(str(a) for a in payload.get("attempts") or ()),
            parked=tuple(dict(p) for p in payload.get("parked") or ()),
            paused_by=str(payload.get("paused_by", "") or ""),
            capability_requests=dict(
                payload.get("capability_requests") or {}),
            last_request_at=dict(payload.get("last_request_at") or {}),
            request_times=tuple(
                float(t) for t in (payload.get("request_times") or ())),
            rate_deferred=dict(payload.get("rate_deferred") or {}),
            terminal_reason=str(payload.get("terminal_reason", "")),
            iterations=int(payload.get("iterations", 0) or 0),
            family_coverage=tuple(dict(v) for v in
                                  payload.get("family_coverage") or ()),
            research_state=dict(payload.get("research_state") or {}))


# ---------------------------------------------------------------------------
# The injected collaborators
# ---------------------------------------------------------------------------


class AuthorizationMissing(RuntimeError):
    """The operation is approved but its envelope is not yet issued.

    The approval is durable and stays bound to the fingerprint; the
    campaign parks in ``waiting_for_approval`` with the reason until the
    operator's two out-of-band references issue the envelope through the
    existing seam.  Execution never fabricates an outcome for this state.
    """


class OperatorInputRequired(RuntimeError):
    """A collaborator needs specific operator input before it can proceed.

    Raised by an execution collaborator when the operation genuinely
    requires a value only the operator has (for example a program-policy
    research identification handle).  The scheduler converts it into a
    durable input request and parks the operation; the operator's answer
    resumes it from the checkpoint -- no completed work repeats.
    """

    def __init__(self, question: str, reason: str,
                 metadata: Optional[Mapping[str, Any]] = None) -> None:
        super().__init__(question)
        self.question = question
        self.reason = reason
        self.metadata = dict(metadata or {})


@dataclasses.dataclass(frozen=True)
class StepResult:
    """What one executed research step established."""

    kind: str
    statement: str
    confidence: str = "derived"
    request_cost: int = 0
    provenance: str = ""
    detail: Mapping[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class PreparationOutcome:
    """What the class-2 preparation collaborator produced."""

    ok: bool
    operation_fingerprint: str = ""
    detail: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    refusal: str = ""


def operation_fingerprint(asset: str, action: Mapping[str, Any]) -> str:
    """A digest over exactly what the operator would approve, and nothing
    else: the asset, the capability, the resolved inputs and the declared
    cost.  A change to any of them changes the fingerprint."""
    parts = [
        "bbh-scheduled-operation-v1", asset,
        action.get("capability_id", ""),
        json.dumps(dict(action.get("resolved_inputs") or {}), sort_keys=True),
        action.get("objective", ""), action.get("expected_cost_requests", 1)]
    # Legacy fingerprints are byte-identical.  Unified staged operations
    # additionally bind their research stage and exact evidence parents so two
    # logically distinct operations cannot share one approval.
    if action.get("research_stage"):
        parts.extend((action.get("research_stage", ""),
                      json.dumps(sorted(str(v) for v in
                                        action.get("dependencies") or ()),
                                 sort_keys=True)))
    material = "|".join(str(part) for part in parts)
    return "opfp-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class SchedulerCollaborators:
    """Everything the scheduler needs from the outside world.

    Defaults are deterministic offline stubs so the module is usable (and
    testable) without a GUI, a store or a network path.  Production wiring
    (the GUI/CLI) substitutes the real services.
    """

    def offline_research(self, asset: str, action: Mapping[str, Any],
                         context: Mapping[str, Any]) -> StepResult:
        """Class 1: deterministic offline research for one action."""
        return StepResult(
            kind="hypothesis",
            statement=("a hypothesis derived from the %s contract for %s"
                       % (action.get("capability_id", "capability"), asset)),
            confidence="hypothesis",
            provenance="capability contract")

    def prepare(self, asset: str, action: Mapping[str, Any],
                context: Mapping[str, Any]) -> PreparationOutcome:
        """Class 2: offline preparation of one exact operation."""
        return PreparationOutcome(
            ok=True,
            operation_fingerprint=operation_fingerprint(asset, action),
            detail={"prepared": True, "asset": asset,
                    "capability_id": action.get("capability_id", "")})

    def ensure_fresh_issuance(self, asset: str, action: Mapping[str, Any],
                              context: Mapping[str, Any]) -> Dict[str, Any]:
        """Class 3 support: issue/refresh the envelope before execution.

        The default wiring has no way to mint an envelope, so the honest
        answer is "no issuance support": the campaign then parks the
        approved operation for the operator's genuine issuance rather
        than executing without authority.  The production wiring overrides
        this with the recorded-issuance refresh, bounded by the same
        guards the operator's own issuance runs through.
        """
        return {"refreshed": False,
                "reason": "this wiring has no issuance support; the "
                          "operator's issuance is required"}

    def execute_target_facing(self, asset: str, action: Mapping[str, Any],
                              context: Mapping[str, Any]) -> StepResult:
        """Class 3: the existing operator-gated execution path.

        The default collaborator never runs anything: a real caller injects
        the Phase 31 caller-side driver, and the scheduler reaches this only
        after a recorded, fingerprint-bound operator approval.
        """
        return StepResult(
            kind="inconclusive",
            statement="no execution collaborator was wired; the operation "
                      "stayed at its approval boundary",
            confidence="hypothesis",
            provenance="scheduler default collaborator")

    def raise_input(self, *, asset: str, action: Mapping[str, Any],
                    question: str, reason: str,
                    input_type: str = "text",
                    sensitivity: str = "normal",
                    component: str = "campaign_scheduler",
                    metadata: Optional[Mapping[str, Any]] = None) -> str:
        """Record an operator input request; return its request id."""
        request_id = "ireq-" + hashlib.sha256(
            ("%s|%s" % (asset, question)).encode("utf-8")).hexdigest()[:16]
        return request_id


# ---------------------------------------------------------------------------
# The scheduler
# ---------------------------------------------------------------------------


class CampaignScheduler:
    """The durable adaptive loop over one campaign plan."""

    def __init__(self, *, campaign_id: str, data_dir: Path,
                 collaborators: Optional[SchedulerCollaborators] = None,
                 stop_event: Any = None,
                 clock: Any = None,
                 max_iterations: int = 200,
                 model_provider: Any = None) -> None:
        self.campaign_id = validate_campaign_id(campaign_id)
        self.data_dir = Path(data_dir)
        self.collaborators = collaborators or SchedulerCollaborators()
        self._stop = stop_event
        # The clock is a durable WALL clock (epoch seconds), not
        # ``time.monotonic``.  Every one of this class's ten ``_clock()`` uses
        # writes or compares a value that survives the process: the campaign
        # lease (``worker.json``), ``request_times``, ``last_request_at`` and
        # ``rate_deferred`` in ``state.json``.  ``time.monotonic`` is an
        # uptime counter that resets on reboot, so persisting it made every
        # pre-reboot timestamp read as far in the future afterwards:
        # ``elapsed = now - recorded`` went negative, ``minimum_interval -
        # elapsed`` and ``max(0.0, window - (now - oldest))`` became
        # multi-million-second deferrals, and the campaign was rate-starved
        # for days with 27 approved follow-ups it would never run.  See
        # ``_migrate_legacy_monotonic_state`` for the recovery of campaigns
        # already carrying such values.
        self._clock = clock or time.time
        self.max_iterations = max_iterations
        #: The optional local model provider (model assist).  None means
        #: the deterministic path only; a provider never authorizes,
        #: executes, or promotes anything -- its suggestions pass the
        #: same deterministic validation and stay hypothetical.
        self.model_provider = model_provider
        #: The four internal bots (recon / exploit / solver / guardian),
        #: recorded in the same durable journal the GUI's Orchestration
        #: view reads.  Constructed lazily and fail-open: a recording
        #: failure never breaks the campaign loop.
        self._bots: Any = None
        self._lock = threading.RLock()
        #: The worker id this instance claimed the campaign for (set by
        #: :meth:`claim_campaign` on success).  Empty for an unclaimed
        #: instance (tests, direct construction without a claim).
        self.worker_id: str = ""
        #: The campaign's append-only event timeline, created lazily (see
        #: :attr:`_journal`).  Cached because every event append reaches it.
        self._journal_handle: Any = None
        # New approved rate deferrals are journaled only AFTER their state is
        # durable.  The queue is flushed by _persist, never by _settle (which
        # runs before the atomic write).
        self._pending_rate_deferrals: List[Dict[str, Any]] = []
        #: The fencing token granted by the durable worker lease.
        #: A renewal or release presents it; a same-id claim without
        #: it is refused rather than trusted.
        self._lease_token: int = 0


    # -- the worker lease -----------------------------------------------------

    def claim_campaign(self, worker_id: str,
                       lease_seconds: int = 300,
                       owner_pid: int = 0) -> Optional[str]:
        """Claim this campaign through the fenced worker lease.

        The lease module refuses a torn record and a same-id claim without a
        matching fencing token, and advances the token on a takeover.  A
        refusal is returned in the same human-readable shape this method has
        always returned, so every caller keeps its contract.
        """
        from agent.worker_lease import (
            LeaseCorrupt, LeaseError, LeaseRefused, WorkerLease)
        lease = WorkerLease(self.root, campaign_id=self.campaign_id,
                            current_epoch=self._clock,
                            pid_alive=lambda pid: _pid_alive(pid))
        try:
            grant = lease.claim(
                worker_id, lease_seconds=lease_seconds,
                owner_pid=owner_pid,
                fencing_token=(self._lease_token or None))
        except LeaseRefused as exc:
            return str(exc)
        except LeaseCorrupt as exc:
            return ("campaign %s has an unreadable worker lease (%s); it "
                    "must be quarantined before any worker claims it"
                    % (self.campaign_id, exc))
        except LeaseError as exc:
            # Lock contention or a lock-file failure is a refusal to claim,
            # never a reason to run the campaign unlocked or crash the run.
            return ("campaign %s could not acquire its worker lease: %s"
                    % (self.campaign_id, exc))
        self.worker_id = worker_id
        self._lease_token = grant.fencing_token
        return None

    def adopt_worker_lease(self, worker_id: str, fencing_token: int) -> bool:
        """Adopt a lease generation a repair already claimed.

        A recovery worker may claim through :class:`WorkerLease` directly
        (quarantining a torn record first).  This method verifies that the
        presented generation is the current one before the scheduler uses it,
        so adoption is proof of the lease, not a bypass of it.
        """
        from agent.worker_lease import WorkerLease
        if not WorkerLease(
                self.root, campaign_id=self.campaign_id,
                current_epoch=self._clock,
                pid_alive=lambda pid: _pid_alive(pid)).validate(
                    worker_id, fencing_token):
            return False
        self.worker_id = worker_id
        self._lease_token = int(fencing_token)
        return True

    def renew_campaign_lease(self, worker_id: str,
                             lease_seconds: int = 300,
                             owner_pid: int = 0) -> None:
        """Extend the lease this worker already holds.

        A renewal is a claim presenting the fencing token granted at claim
        time; the module refuses a stale token or a different worker id.
        """
        if str(worker_id) != str(self.worker_id):
            return
        self.claim_campaign(worker_id, lease_seconds, owner_pid=owner_pid)

    def release_campaign_lease(self, worker_id: str) -> None:
        """Release the generation this worker was granted.

        The finished-worker path historically released by id alone.  When
        this instance holds a token it is enforced; when a fresh instance
        only knows the id, ``release_by_worker`` keeps the old contract
        (it still refuses a torn record or a different holder).
        """
        from agent.worker_lease import LeaseError, WorkerLease
        lease = WorkerLease(self.root, campaign_id=self.campaign_id,
                            current_epoch=self._clock,
                            pid_alive=lambda pid: _pid_alive(pid))
        try:
            if self._lease_token:
                lease.release(worker_id, self._lease_token)
            else:
                lease.release_by_worker(worker_id)
        except LeaseError:
            # A release that cannot take the lock is a no-op; the lease will
            # expire or be fenced, and the worker must not crash on it.
            return
        if str(worker_id) == str(self.worker_id):
            self.worker_id = ""
            self._lease_token = 0

    def lease_holder(self) -> Optional[Dict[str, Any]]:
        """The current lease as a plain record, or None.

        A torn record is reported as an *unreadable holder*, not as "no
        holder": the takeover check in ``_iterate`` must stop rather than run
        beside a lease whose owner cannot be established, and the claim path
        returns the quarantine refusal.
        """
        from agent.worker_lease import LeaseCorrupt, WorkerLease
        try:
            record = WorkerLease(
                self.root, campaign_id=self.campaign_id,
                current_epoch=self._clock,
                pid_alive=lambda pid: _pid_alive(pid)).read()
        except LeaseCorrupt:
            return {"campaign_id": self.campaign_id,
                    "worker_id": "__unreadable_lease__",
                    "owner_pid": 0,
                    "lease_until": float("inf"),
                    "corrupt": True}
        return record.to_dict() if record is not None else None

    # -- persistence ---------------------------------------------------------


    @property
    def root(self) -> Path:
        return campaign_child_path(
            self.data_dir / "autonomous_campaigns", self.campaign_id)

    def state_path(self) -> Path:
        return self.root / "state.json"

    @property
    def input_answers_dir(self) -> Path:
        """Durable operator answers survive a concurrent stale state write."""
        return self.root / "input_answers"

    @property
    def approvals_recorded_dir(self) -> Path:
        """Durable fingerprint approvals survive a stale state write."""
        return self.root / "approvals_recorded"

    @property
    def bots(self) -> Any:
        """The four internal bots, lazily constructed and fail-open.

        The bots are the scheduler's own stages recorded in the durable
        journal the GUI's Orchestration view reads; a journal failure
        degrades the recording, never the campaign.
        """
        if self._bots is None:
            try:
                from agent.scheduler_bots import SchedulerBots
                self._bots = SchedulerBots(self.data_dir, self.campaign_id)
            except Exception:  # noqa: BLE001 - recording is best-effort
                class _Silent:
                    def __getattr__(self, name: str) -> Any:
                        return lambda *a, **k: None
                self._bots = _Silent()
        return self._bots

    # -- the durable event timeline ----------------------------------------- #

    @property
    def _journal(self):
        """The campaign's append-only event timeline (fail-open).

        Recording never breaks the campaign loop: a journal that cannot be
        created degrades this to a recorder that keeps the events in the
        in-state window instead, so no event is lost by failing to record it.
        """
        if self._journal_handle is None:
            try:
                from agent.campaign_journal import CampaignJournal
                self._journal_handle = CampaignJournal(self.data_dir,
                                                        self.campaign_id)
            except Exception:  # noqa: BLE001 - recording is best-effort
                class _NoJournal:
                    path = None

                    def append(self, event):
                        raise OSError("journal unavailable")

                    def verify(self):
                        return 0, "journal unavailable"
                self._journal_handle = _NoJournal()
        return self._journal_handle

    def _record(self, state: SchedulerState,
                events: Tuple[Mapping[str, Any], ...]
                ) -> Tuple[Mapping[str, Any], ...]:
        """Record events in the durable timeline AND the recent window.

        Returns the resulting window so the caller's ``state.events = ...``
        sites keep their original shape.

        This is the single chokepoint every event in this class passes
        through, so the durable record and the bounded in-state window cannot
        drift apart.  The journal is written FIRST: if it fails, the events are
        kept in the window (unbounded for this step) rather than dropped,
        because the journal is the only copy once the window rolls.

        A journal write is fsynced and never blocks: the campaign's own
        budget, scope and approval gates are unaffected by a recording
        failure, exactly as the bots already degrade.
        """
        window = tuple(state.events or ())
        for event in events:
            try:
                self._journal.append(event)
            except Exception:  # noqa: BLE001 - never lose the event
                window = window + (dict(event),)
                continue
            window = window[-(EVENT_WINDOW - 1):] + (dict(event),)
        return window

    def _persist(self, state: SchedulerState) -> None:
        if str(state.campaign_id) != str(self.campaign_id):
            raise ValueError("campaign state identity does not match the scheduler")
        path = self.state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        # Backstop, not the rule: ``_record`` bounds as it appends, but a
        # state loaded from a file written before the window existed can still
        # carry more than EVENT_WINDOW, and that excess must not be written
        # back out (it would re-grow the file this class is bounded to avoid).
        state.events = tuple(state.events)[-EVENT_WINDOW:]
        durable = state.to_dict()
        # The candidate edges are a pure derived projection of the campaign's
        # retained records -- the chain analysis re-derives them from
        # ``observations`` and ``hypotheses`` on every pass -- and an edge's
        # ``edge_id`` does not cover its prose.  Persisting the full form
        # repeated the same templated sentences for every edge: the live
        # campaign wrote 29,128 edges at 941 bytes each, 14.6 MB of it
        # byte-identical boilerplate.  The durable form keeps the identity and
        # what genuinely varies; ``load_state`` re-attaches the rest from the
        # templates that produced it (``agent.chain_discovery``).
        durable["candidate_edges"] = [
            dict(e) for e in self._compact_edges(state.candidate_edges)]
        payload = json.dumps(durable, sort_keys=True,
                             indent=2).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                            prefix=".state-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            # Windows: os.replace fails with a sharing violation while
            # another process holds the target open.  The durable state is
            # written by the supervisor, the GUI and a resume in
            # different processes; a bounded retry rides out the race.
            for attempt in range(4):
                try:
                    os.replace(tmp_name, path)
                    break
                except PermissionError:
                    if attempt == 3:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        self._flush_rate_deferral_observations()

    def _flush_rate_deferral_observations(self) -> None:
        """Journal new approved deferrals after their durable checkpoint."""
        if not self._pending_rate_deferrals:
            return
        pending = tuple(self._pending_rate_deferrals)
        # load_state may migrate and persist reentrantly.  Remove the notices
        # BEFORE any bot/read-back call so a nested flush cannot duplicate them.
        self._pending_rate_deferrals.clear()
        for notice in pending:
            key = str(notice["key"])
            asset = str(notice["asset"])
            self.bots.guardian(
                "rate window enforced for an approved operation: "
                "%s deferred %.1fs" % (asset, float(notice["retry_after"])),
                asset=asset, fingerprint=str(notice["fingerprint"]),
                retry_after=round(float(notice["retry_after"]), 3))

            def _durable_deferral(key: str = key) -> str:
                persisted = self.load_state()
                if persisted is not None and persisted.rate_deferred.get(key):
                    return "durable rate deferral present for " + key
                return "durable rate deferral missing for " + key

            self.bots.repair(
                failure_class="rate_window",
                reason=("the approved operation is deferred until the shared "
                        "rate window permits its one request"),
                asset=asset, capability_id=str(notice["capability_id"]),
                outcome_validator=_durable_deferral)

    def load_state(self) -> Optional[SchedulerState]:
        path = self.state_path()
        if not path.is_file():
            return None
        # The state is written atomically, but a read that lands between a
        # replace and a concurrent writer's retry can still observe a
        # transient decode failure; a bounded retry reads the durable
        # record instead of failing a scheduler pass on a race.
        last_error: Optional[ValueError] = None
        for attempt in range(4):
            try:
                state = SchedulerState.from_dict(
                    json.loads(path.read_text(encoding="utf-8")))
                if str(state.campaign_id) != str(self.campaign_id):
                    raise ValueError("campaign state identity does not match its path")
            except ValueError as exc:
                last_error = exc
                time.sleep(0.05 * (attempt + 1))
                continue
            migrated = self._migrate_legacy_monotonic_state(
                self._compact_loaded(self._expand_loaded(state)))
            self._reapply_durable_answers(migrated)
            self._reapply_durable_approvals(migrated)
            return self._expire_passed_deferrals(migrated)
        raise last_error if last_error is not None else \
            ValueError("the campaign state could not be read")

    @staticmethod
    def _compact_edges(edges: Any) -> Any:
        """The durable form of the candidate edges (``chain_discovery``)."""
        from agent.chain_discovery import compact_candidate_edges
        return compact_candidate_edges(edges)

    @staticmethod
    def _expand_loaded(state: SchedulerState) -> SchedulerState:
        """Re-attach the templated edge prose the durable form omits.

        An edge stored in full form (one written before this compaction
        existed) is passed through unchanged, so a mixed file loads correctly.
        """
        if not state.candidate_edges:
            return state
        identity = state.candidate_edges[0]
        if "preconditions" in identity and "confidence_explanation" in identity:
            return state                     # already full
        from agent.chain_discovery import expand_candidate_edges
        state.candidate_edges = expand_candidate_edges(state.candidate_edges)
        return state

    def _compact_loaded(self, state: SchedulerState) -> SchedulerState:
        """Recover a state file written before the event window existed.

        The autonomous campaign family kept every event in ``state.json``
        because it had no durable timeline to move them to, so those files
        only ever grew (one reached 108.9 MB).  Now that every event is
        journaled as it is recorded, the excess in an old file is redundant
        *once the journal holds it* -- so this moves it there rather than
        dropping it.

        The order matters and is the whole safety property:

        1. if the journal already holds everything the window holds, trim the
           excess -- the ``_record`` chokepoint guarantees this for any state
           written since the journal existed;
        2. otherwise BACKFILL every event the window holds that the journal
           does not, re-verify the chain, and only then trim;
        3. if either the backfill or the verification fails, leave the state
           exactly as it is.

        Step 2 backfills the WHOLE window, not just the excess that the trim
        would drop.  Backfilling only the excess is the tempting shortcut and
        it loses events: the window keeps ``EVENT_WINDOW`` entries, the next
        ``_record`` rolls the oldest one out of the window, and that entry is
        in neither place.  Every entry the window holds must be journaled
        BEFORE any of them is dropped.

        Step 2 is why a pre-journal campaign recovers at all: its 132,933
        events were never journaled, so waiting for the journal to grow to
        cover them would never trim anything.  They are migrated to their
        durable home, not deleted.  Nothing is ever removed from a state file
        that is not first recorded somewhere else.
        """
        events = tuple(state.events)
        if len(events) <= EVENT_WINDOW:
            return state
        journal = self._journal
        try:
            recorded, problem = journal.verify()
        except Exception:  # noqa: BLE001 - an unreadable journal proves nothing
            return state
        if problem is not None:
            return state
        # Count alone does not prove preservation.  The overlapping payloads
        # must be identical before any legacy event may be trimmed or backfilled.
        try:
            journal_events = [dict(record.get("event") or {})
                              for record in journal.replay()]
        except Exception:
            return state
        if len(journal_events) != recorded:
            return state
        for index, event in enumerate(events):
            if index >= recorded:
                break
            if journal_events[index] != dict(event):
                return state
        # ``recorded`` counts what the journal holds.  It is a prefix of this
        # campaign's history, so ``events[recorded:]`` is exactly the part of
        # the window the journal does not have yet -- which makes a retry
        # after a partial backfill idempotent rather than duplicating.
        if recorded < len(events):
            try:
                # One fsynced batch, not one fsync per event: a 142,893-event
                # pre-journal campaign took five minutes per-event and about a
                # second batched.  The guarantee is the batch reaching the disk
                # or ``verify`` refusing to back the trim.
                journal.append_many(events[recorded:])
                if journal.verify()[1] is not None:
                    return state
            except Exception:  # noqa: BLE001 - never trim what we could not save
                return state
        state.events = events[-EVENT_WINDOW:]
        state.events_compacted = True
        return state



    #: Any value below this is not a Unix epoch timestamp for a real event
    #: (2001-09-09), so a persisted timestamp under it was written by a clock
    #: that is NOT an epoch -- historically ``time.monotonic``.
    EPOCH_FLOOR = 1_000_000_000

    def _expire_passed_deferrals(self, state: SchedulerState) -> SchedulerState:
        """A deferral whose deadline has passed is not a deferral any more.

        Runs on EVERY load, not only when the rate migration fires: the live
        campaign's rate timestamps were already repaired, so the migration's
        early return was the path it took, and its eight expired durations kept
        reporting ``paused_by: rate_window`` for nine hours.
        """
        if not state.parked:
            return state
        cleared = self._clear_expired_deferrals(state.parked, state.rate_deferred)
        if len(cleared) == len(state.parked):
            # The helper only ever REMOVES a duration, so an equal length with
            # changed content is still a change.
            same = all(a is b for a, b in zip(cleared, state.parked))
            if same:
                return state
        state.parked = cleared
        return state

    def _clear_expired_deferrals(self, parked: Any,
                                 rate_deferred: Any) -> Tuple[Any, ...]:
        """Drop ``retry_after`` from parks whose deadline has already passed.

        A parked record's ``retry_after`` is a DURATION in seconds; the epoch
        the campaign actually recorded in ``rate_deferred`` is what decides
        whether the window is still binding.  A record with no epoch entry has
        no deadline to test and keeps its duration.
        """
        now = float(self._clock())
        if not (self.EPOCH_FLOOR <= now):
            now = float(time.time())
        out: List[Any] = []
        for record in parked or ():
            if not record.get("retry_after"):
                out.append(record)
                continue
            key = "%s|%s" % (str(record.get("asset", "")),
                             str(record.get("capability_id", "")))
            deadline = float((rate_deferred or {}).get(key, 0.0) or 0.0)
            # Only a deadline that HAS PASSED clears the duration.  A record
            # with no epoch entry at all keeps it: there is no evidence the
            # window has expired, and assuming it has would let a live
            # deferral be spun against.
            if (not deadline) or deadline > now:
                out.append(record)
                continue
            record = dict(record)
            record.pop("retry_after", None)
            out.append(record)
        return tuple(out)

    def _looks_like_monotonic(self, value: Any) -> bool:
        """Could this persisted value have come from a non-epoch clock?"""
        try:
            number = float(value)
        except (TypeError, ValueError):
            return False
        if number != number or number in (float("inf"), float("-inf")):
            return False
        return 0.0 < number < self.EPOCH_FLOOR

    def _migrate_legacy_monotonic_state(self, state: SchedulerState
                                        ) -> SchedulerState:
        """Recover a campaign whose persisted timestamps are not epochs.

        The scheduler used to write ``time.monotonic()`` into ``state.json``.
        After a reboot that counter restarts near zero, so those values sit
        far in the future and the rate limiter computes a negative elapsed
        time -- which turns into a deferral of days and starves the campaign.

        The values cannot be CONVERTED: the boot at which they were written
        may be gone, so their epoch equivalent is unknowable.  The recovery
        is therefore conservative and explicit:

        * the request-window evidence (``request_times``,
          ``last_request_at``, ``rate_deferred``) is transient rate
          bookkeeping, not budget accounting.  It is reset to the CURRENT
          time, so the campaign must wait a full window before its next
          request rather than being granted a fresh allowance;
        * the BUDGET accounting (``campaign_requests_spent``,
          ``capability_requests``, ``attempts``, the Phase 31 ledger) is
          left exactly as it stands -- no request history is erased and no
          allowance is granted;
        * the migration is recorded in durable state with its reason, so the
          operator can see it happened and why.

        Returns the state unchanged when nothing needs migrating, so the
        common path costs one comparison.
        """
        stale: Dict[str, Any] = {
            "request_times": [t for t in (state.request_times or ())
                              if self._looks_like_monotonic(t)],
            "last_request_at": [k for k, v
                                in (state.last_request_at or {}).items()
                                if self._looks_like_monotonic(v)],
            "rate_deferred": [k for k, v
                              in (state.rate_deferred or {}).items()
                              if self._looks_like_monotonic(v)],
        }
        # A parked record's ``retry_after`` is a DURATION in seconds, and
        # ``_rate_allows`` bounds it by the window or the minimum interval --
        # both of which come from the plan's own rate configuration.  A
        # duration in the millions of seconds is therefore not a deferral but
        # a non-epoch clock's uptime counter that was written into it: the
        # live ``camp-comprehensive-e02551cca4b5`` carried 1,794,157,722 and
        # 1,731,275 second "deferrals", which kept ``_settle`` pausing the
        # campaign on a window that had long expired.
        # This is checked BEFORE the early exit below, because a campaign whose
        # rate TIMESTAMPS were already migrated (the common case after one
        # recovery) still carries its starved durations -- the live campaign is
        # exactly that, and skipping it would strand the campaign forever.
        rate = state.plan.get("budget") or {}
        window = float(rate.get("window_seconds", 60.0) or 60.0)
        per_window = int(rate.get("requests_per_window", 4) or 4)
        interval = window / float(per_window) if per_window > 0 else window
        parked = []
        starved_parks = 0
        for record in (state.parked or ()):  # pragma: no branch - small tuples
            value = record.get("retry_after")
            try:
                number = float(value) if value is not None else 0.0
            except (TypeError, ValueError):
                number = 0.0
            # ONLY the duration bound applies here.  ``_looks_like_monotonic``
            # tests whether a value could be a non-epoch TIMESTAMP, and every
            # legitimate deferral duration is far below one, so using it here
            # would rewrite every parked record in the campaign.
            if number > window:
                record = dict(record)
                record["retry_after"] = round(interval, 3)
                starved_parks += 1
            parked.append(record)
        if starved_parks:
            state.parked = tuple(parked)
        # An EXPIRED deferral is cleared on load too, not only inside
        # ``_settle``.  A record whose ``retry_after`` deadline has passed is
        # not waiting on the transport any more, and leaving the duration on it
        # made a freshly-loaded campaign look paused on a window that had long
        # expired -- the live campaign sat "paused" for nine hours that way.
        # ``_settle`` clears it per pass; this makes the loaded state honest.
        if not any(stale.values()) and not starved_parks:
            return state
        # The migration writes durable epoch values, so it needs an epoch.
        # It uses the scheduler's own clock when that clock IS an epoch (the
        # normal case, and what an injected test clock provides), and falls
        # back to the wall clock otherwise -- inheriting a non-epoch clock
        # would write more monotonic-shaped values and re-migrate forever.
        now = float(self._clock())
        if not (self.EPOCH_FLOOR <= now):
            now = float(time.time())
        # The cooldown: the window's own interval is applied to every asset
        # that made a request, so the next request waits rather than firing.
        rate = state.plan.get("budget") or {}
        window = float(rate.get("window_seconds", 60.0) or 60.0)
        per_window = int(rate.get("requests_per_window", 4) or 4)
        interval = window / float(per_window) if per_window > 0 else window
        state.last_request_at = {
            asset: (now if self._looks_like_monotonic(value) else value)
            for asset, value in (state.last_request_at or {}).items()}
        state.request_times = tuple(
            now for t in (state.request_times or ())
            if self._looks_like_monotonic(t))
        state.rate_deferred = {
            key: (now + interval if self._looks_like_monotonic(value)
                  else value)
            for key, value in (state.rate_deferred or {}).items()}
        state.events = self._record(state, ({
            "event": "rate_time_base_migrated",
            "reason": ("persisted rate timestamps were written with a "
                       "non-epoch clock (time.monotonic) and cannot be "
                       "converted after a reboot; the rate window was reset "
                       "to a full cooldown instead of erasing budget"),
            "stale_request_times": len(stale["request_times"]),
            "stale_assets": len(stale["last_request_at"]),
            "stale_deferrals": len(stale["rate_deferred"]),
            "stale_parked_retry_after": starved_parks,
            "cooldown_applied_seconds": round(interval, 3),
            "budget_accounting_preserved": True,
            "at": _utc_now()},))
        self._persist(state)
        self.bots.repair(
            failure_class="rate_time_base_mismatch",
            reason=("persisted rate timestamps came from a non-epoch clock "
                    "and were unrecoverable after a reboot; a cooldown was "
                    "applied and the budget accounting preserved"),
            asset="", capability_id="",
            outcome_validator=lambda: "rate window reset to a full cooldown")
        return state

    # -- launch and the loop -------------------------------------------------

    def launch(self, plan: Mapping[str, Any], *,
                tick: Optional[int] = None) -> SchedulerState:
        """Start (or adopt) the durable campaign for this plan.

        Pressing the button twice never restarts a campaign: an existing
        durable state is adopted as it stands.  The one exception is a
        campaign BLOCKED at plan time: the operator's fresh launch with a
        newly eligible plan is the operator's own decision to retry with
        the current scope, so the blocked state is superseded by the new
        plan (the recent events are carried over, nothing hidden).
        ``tick`` bounds the first pass so a supervisor yields control and
        resumes on the next tick.
        """
        with self._lock:
            existing = self.load_state()
            if existing is not None:
                if existing.status != CampaignStatus.BLOCKED.value or \
                        not (plan.get("assets") or ()):
                    return existing
                # The blocked campaign is superseded: same identity, a
                # fresh plan that now has eligible assets.  Record the
                # supersession rather than silently rewriting history.
                carried = tuple(existing.events)[-64:]
                state = SchedulerState(
                    campaign_id=self.campaign_id,
                    program_id=str(plan.get("program_id", "")),
                    mode=str(plan.get("mode", "")),
                    status=CampaignStatus.RUNNING.value,
                    started_utc=_utc_now(),
                    updated_utc=_utc_now(),
                    plan=dict(plan),
                    coverage=tuple(
                        AssetCoverage(asset=str(a.get("asset", "")),
                                      state=CoverageState.PLANNED.value)
                        for a in plan.get("assets") or ()),
                    budgets=self._initial_budgets(plan),
                    events=carried + ({"event": "blocked_plan_superseded",
                                       "at": _utc_now(),
                                       "detail": {
                                           "reason":
                                               str(existing.terminal_reason),
                                           "new_eligible_assets":
                                               len(plan.get("assets")
                                                   or ())}},),
                    attempts=())
                self._persist(state)
                state = self.load_state()
                if state is None:
                    return existing
                self.bots.recon(
                    "blocked plan superseded: the current published scope "
                    "now yields %d eligible asset(s)"
                    % len(plan.get("assets") or ()),
                    eligible_assets=len(plan.get("assets") or ()))
                self._persist(state)
                return self.run(max_iterations=tick)
            plan = dict(plan)
            mode = str(plan.get("mode", ""))
            state = SchedulerState(
                campaign_id=self.campaign_id,
                program_id=str(plan.get("program_id", "")),
                mode=mode,
                status=CampaignStatus.RUNNING.value,
                started_utc=_utc_now(),
                updated_utc=_utc_now(),
                plan=plan,
                coverage=tuple(
                    AssetCoverage(asset=str(a.get("asset", "")),
                                  state=CoverageState.PLANNED.value)
                    for a in plan.get("assets") or ()),
                budgets=self._initial_budgets(plan),
                events=(),
                attempts=())
            self.bots.recon(
                "plan built: %d eligible asset(s), capabilities ranked, "
                "budgets derived" % len(plan.get("assets") or ()),
                eligible_assets=len(plan.get("assets") or ()),
                mode=str(mode))
            state.events = self._record(state, ({"event": "campaign_launched", "at": _utc_now(),
                              "detail": {
                                  "mode": mode,
                                  "eligible_assets": len(plan.get("assets")
                                                         or ()),
                                  "request_limit": (plan.get("budget") or {})
                                  .get("campaign_total_requests", 0)}},))
            if mode not in _KNOWN_MODES or not plan.get("assets"):
                state = self._finish(
                    state, CampaignStatus.BLOCKED,
                    "unknown campaign mode %r" % mode
                    if mode not in _KNOWN_MODES
                    else "the plan has no eligible asset to research")
                self._persist(state)
                return state
            blockers = [str(b) for b in plan.get("blockers") or ()]
            if blockers:
                state = self._finish(
                    state, CampaignStatus.BLOCKED,
                    "the plan itself is blocked: " + "; ".join(blockers))
                self._persist(state)
                return state
            self._persist(state)
            return self.run(max_iterations=tick)

    @staticmethod
    def _initial_budgets(plan: Mapping[str, Any]) -> Dict[str, Any]:
        budget = plan.get("budget") or {}
        return {"campaign_requests_spent": 0,
                "campaign_request_limit": int(
                    budget.get("campaign_total_requests", 0) or 0),
                "per_asset_limit": int(budget.get("per_asset_requests", 0)
                                       or 0),
                "per_action_limit": int(budget.get("per_action_requests", 0)
                                        or 0)}

    def run(self, *, max_iterations: Optional[int] = None)             -> SchedulerState:
        """Run the adaptive loop until it is terminal, parked or bounded.

        Every iteration persists first-class durable state, so a crash
        between iterations loses nothing and ``resume`` continues exactly
        where this left off.  ``max_iterations`` bounds THIS call -- the
        supervisor's tick passes a small bound so it yields control and
        resumes on the next tick, and a direct caller may omit it for the
        module-wide bound.
        """
        with self._lock:
            state = self.load_state()
            if state is None:
                raise ValueError("no launched campaign to run: %s"
                                 % self.campaign_id)
            bound = self.max_iterations if max_iterations is None                 else max(1, int(max_iterations))
            # ``max_iterations`` bounds THIS call's iterations, not the
            # campaign's lifetime total: a supervisor tick may run eight
            # iterations per pass while the durable campaign runs for
            # hundreds across many passes and restarts.
            started = state.iterations
            while (state.status == CampaignStatus.RUNNING.value
                   and (state.iterations - started) < bound):
                if self._is_stopped():
                    state = self._finish(state, CampaignStatus.STOPPED,
                                         "the global stop was raised")
                    self._persist(state)
                    break
                state = self._iterate(state)
                self._persist(state)
            if state.iterations >= self.max_iterations and \
                    state.status not in _TERMINAL_STATUSES:
                state.terminal_reason = state.terminal_reason or (
                    "the run's iteration bound was reached; the campaign is "
                    "resumable from its durable state")
            return state

    def resume(self, *, max_iterations: Optional[int] = None,
               advance: bool = True) -> SchedulerState:
        """Continue a parked, waiting or interrupted campaign, bounded."""
        with self._lock:
            state = self.load_state()
            if state is None:
                raise ValueError("no campaign to resume: %s"
                                 % self.campaign_id)
            # Recovery first, on every resume: observations the old
            # run-time classifier misclassified are repaired (once per
            # record, with the repair recorded), and approved operations
            # consumed by zero-request infrastructure refusals are
            # re-armed -- whatever the campaign's current status.
            self._reclassify_retained_observations(state)
            self._rearm_unwired_approved_operations(state)
            self._rearm_never_executed_attempts(state)
            # The durable Phase 31 ledger is the record of what actually
            # left the transport: an execution whose absorption was lost
            # to a process restart is recovered here, once (idempotent).
            self._absorb_ledger_executions(state)
            # Reconcile durable candidates with the evidence stored inside
            # them.  Stage-B completion is keyed by the evidence fingerprint,
            # so a tightened candidate rule would otherwise leave an
            # unverified 404-backed candidate untouched forever.
            from agent.candidate_finding import reconcile_candidate_findings
            before_candidates = len(state.candidate_findings)
            state.candidate_findings = reconcile_candidate_findings(
                state.candidate_findings,
                [str(f.get("finding_id", ""))
                 for f in state.candidate_findings])
            projection_changed = False
            if len(state.candidate_findings) != before_candidates:
                projection_changed = True
                state.events = self._record(state, ({
                    "event": "candidate_evidence_reconciled",
                    "removed": before_candidates - len(
                        state.candidate_findings),
                    "remaining": len(state.candidate_findings),
                },))
            stage_b = dict((state.research_state or {}).get("stage_b") or {})
            if stage_b and int(stage_b.get("candidate_count", 0) or 0) != \
                    len(state.candidate_findings):
                projection_changed = True
                stage_b["candidate_count"] = len(state.candidate_findings)
                state.research_state = {
                    **(state.research_state or {}), "stage_b": stage_b}
            coverage_reconciled = self._reconcile_parked_coverage(state)
            if coverage_reconciled:
                projection_changed = True
                state.events = self._record(state, ({
                    "event": "coverage_reconciled_to_parked_operations",
                    "assets": coverage_reconciled,
                },))
            if projection_changed:
                self._persist(state)
            # The evidence-driven behavioural derivation, on every resume
            # and behind its own durable flag.  This is the operator-facing
            # entry point: a campaign parked awaiting approval is dormant
            # (the supervisor only ticks RUNNING campaigns, which is the
            # correct boundary -- new target-facing work needs approval),
            # so deriving on resume is how the campaign picks up work its
            # own evidence has justified since it parked.  Every derived
            # action is a class-3 operation that parks for the operator's
            # approval, so nothing runs unauthorized.  On the live Coinbase
            # campaign this is what turns 22 retained-evidence candidates
            # into 14 approvable follow-ups across four distinct behaviour
            # classes instead of leaving them derived-but-disconnected.
            if _behavioral_needs_derivation(state):
                self._derive_behavioral_follow_ups(state)
            if _reflection_needs_derivation(state):
                self._derive_reflection_context_follow_ups(state)
            if state.status in _TERMINAL_STATUSES:
                if state.status == CampaignStatus.COMPLETED.value and \
                        not state.plan.get("follow_up_derived"):
                    # A completed campaign whose follow-up pass hasn't
                    # been derived yet: derive it now.
                    state.plan["follow_up_derived"] = True
                    self.derive_follow_up_pass(state)
                elif state.status == CampaignStatus.COMPLETED.value and \
                        not state.plan.get("follow_up_evidence_derived"):
                    # A campaign derived under the earlier same-input
                    # derivation: re-derive once.  The derivation is
                    # idempotent -- it supersedes the stale same-input
                    # re-runs and adds only evidence-derived validations
                    # that are not already in the plan.
                    self.derive_follow_up_pass(state)
                    state.plan["follow_up_evidence_derived"] = True
                # Recovery: an approved operation whose execution attempt
                # was an honest no-wire refusal (zero requests, the
                # prepared root missing across a process boundary) never
                # ran -- the recorded approval stands and the operation
                # resumes from its checkpoint instead of the campaign
                # silently losing the operator's decision.
                self._rearm_unwired_approved_operations(state)
                # A completed campaign with schedulable work (including
                # validation-stage follow-ups already in the plan)
                # resumes rather than staying terminal.
                if self._next_action(state) is not None:
                    state.status = CampaignStatus.RUNNING.value
                    state.terminal_reason = ""
                    state.updated_utc = _utc_now()
                    state.events = self._record(state, ({"event": "follow_up_pass_resumed",
                                      "at": state.updated_utc},))
                    self._persist(state)
                    if advance:
                        return self.run(max_iterations=max_iterations)
                    return state
            if state.status != CampaignStatus.RUNNING.value:
                # Paused, awaiting input, awaiting approval or deferred by
                # a rate window: all four are resumable.
                state.status = CampaignStatus.RUNNING.value
                state.paused_by = ""
                state.updated_utc = _utc_now()
                state.events = self._record(state, ({"event": "campaign_resumed",
                                  "by": "operator",
                                  "at": state.updated_utc},))
                self._persist(state)
            if advance:
                return self.run(max_iterations=max_iterations)
            return state

    @staticmethod
    def _approval_executed(state: SchedulerState,
                           approval: Mapping[str, Any]) -> bool:
        """True when the durable Phase 31 ledger under this approval's
        root records a completed execution for the approved operation.

        The engine refuses to replay a completed operation (one-shot
        protection); the campaign state must therefore treat it as done
        rather than re-arming it into an endless refuse loop.
        """
        root = Path(str((approval.get("operation") or {}).get("root", "")))
        if not root.is_dir():
            return False
        events = _verified_ledger_events(root)
        for event in events:
            kind = str(event.get("kind", ""))
            if kind == "evidence_retained":
                return True
            if kind == "phase31_runner_returned" and int(
                    (event.get("detail") or {}).get(
                        "requests_made", 0) or 0) > 0:
                return True
        # A response artifact can survive a crash between transport and the
        # runner-returned ledger append.  It is independent durable proof.
        for event in events:
            if str(event.get("kind", "")) != "executing":
                continue
            target = str((event.get("detail") or {}).get("target_url", ""))
            if target and _retained_response_observation(
                    root, target=target) is not None:
                return True
        return False

    def _absorb_ledger_executions(self, state: SchedulerState
                                  ) -> int:
        """Reconcile the durable Phase 31 ledger into the campaign state.

        The ledger under a prepared root is the durable record of what
        actually left the transport: every completed execution appends an
        ``executing`` event, and a retained response appends
        ``evidence_retained``.  When the process that ran an execution
        died before absorbing its result (an interrupted resume, a
        killed supervisor), the campaign state under-reports the work.
        This recovery reads the ledger and absorbs each completed
        execution once: idempotent by (asset, executed target), so a
        re-run adds nothing and a ledger event is never counted twice.

        Returns the number of executions absorbed.
        """
        import hashlib as _hashlib

        absorbed = 0
        for approval in state.approvals:
            if approval.get("status") != "approved":
                continue
            asset = str(approval.get("asset", ""))
            op_detail = dict(approval.get("operation") or {})
            root = Path(str(op_detail.get("root") or ""))
            if not root.is_dir():
                continue
            # The verified ledger first: the executed target is the identity
            # of the absorption, so the idempotence guard reads it.
            ledger_events = _verified_ledger_events(root)
            preliminary_target = next((
                str((event.get("detail") or {}).get("target_url", ""))
                for event in ledger_events
                if str(event.get("kind", "")) == "executing"
                and str((event.get("detail") or {}).get("target_url", ""))), "")
            auth_id = _root_auth_id(root)
            if any(o.asset == asset
                   and ((int(o.request_cost or 0) > 0
                         and (str(o.detail.get("target_url", "")) ==
                              preliminary_target
                              or (auth_id and str(o.detail.get(
                                  "auth_id", "")) == auth_id)))
                        or (bool(o.detail.get("interrupted_attempt"))
                            and str(o.detail.get("target_url", "")) ==
                            preliminary_target))
                   for o in state.observations):
                # This execution is already in the campaign's corpus:
                # either the normal execution path absorbed it (its record
                # carries the authorization id, and no target_url -- that
                # was the 2026-11-04 Netlify double-count, where the same
                # request was counted twice and the budget overstated by
                # one), or a previous recovery absorbed it from the ledger.
                continue
            executing = [event for event in ledger_events
                         if str(event.get("kind", "")) == "executing"]
            retained = [event for event in ledger_events
                        if str(event.get("kind", "")) == "evidence_retained"]
            runner_returned = [event for event in ledger_events
                               if str(event.get("kind", "")) ==
                               "phase31_runner_returned"]
            if not executing:
                continue
            last_exec = executing[-1]
            expected_target = str((last_exec.get("detail") or {}).get(
                "target_url", ""))
            expected_method = str((last_exec.get("detail") or {}).get(
                "method", "GET"))
            retained = [event for event in retained
                        if not str((event.get("detail") or {}).get(
                            "authorization_id", ""))
                        or str((event.get("detail") or {}).get(
                            "authorization_id", "")) == auth_id]
            runner_returned = [event for event in runner_returned
                               if str((event.get("detail") or {}).get(
                                   "target_url", "")) == expected_target
                               and str((event.get("detail") or {}).get(
                                   "method", "GET")) == expected_method]
            last_ret = retained[-1] if retained else None
            transport_requests = max([int(
                (event.get("detail") or {}).get("requests_made", 0) or 0)
                for event in runner_returned] or [0])
            corroborated = _retained_response_observation(
                root, target=str((last_exec.get("detail") or {}).get(
                    "target_url", "")))
            request_cost = (max(transport_requests, 1)
                            if last_ret is not None or corroborated is not None
                            else transport_requests)
            detail = {
                "execution_class": "class_3_target_facing_execution",
                "target_url": str((last_exec.get("detail") or {}).get(
                    "target_url", "")),
                "ledger_root": str(root),
                "absorption": "recovered from the durable Phase 31 ledger",
            }
            if last_ret is not None:
                ret_detail = dict(last_ret.get("detail") or {})
                detail.update({
                    "authorization_id": str(ret_detail.get(
                        "authorization_id", "")),
                    "mission_id": str(ret_detail.get("mission_id", "")),
                    "observation_count": int(ret_detail.get(
                        "observation_count", 0) or 0),
                    "persisted_path": str(ret_detail.get(
                        "persisted_path", "")),
                    "evidence_classification": "verified_live",
                    "runner_status": "verified_live",
                    "supported": True,
                    "data_object": str(approval.get("capability_id", "")),
                })
                statement = ("the authorized request retained evidence "
                             "(absorbed from the durable ledger)")
                kind = "observation"
                confidence = "observed"
                if corroborated is not None:
                    detail.update(corroborated)
                    detail["evidence_classification"] = "verified_live"
                    detail["runner_status"] = "verified_live"
                    detail["supported"] = True
            else:
                # No ``evidence_retained`` in the ledger.  Before calling
                # the execution merely "completed", check the durable
                # response observations the execution itself wrote: the
                # caller-side execution path persists its derived facts
                # (status, content type, digest, markers) under the root
                # whether or not the campaign absorbed its outcome, so a
                # process that died between the request and its
                # absorption still leaves the durable record.  Reading
                # only the ledger misclassifies such a real observation
                # as inconclusive -- the live Coinbase differential pair
                # (2026-11-04) executed and retained a 404 observation
                # whose ledger carried the ``executing`` event alone.
                if corroborated is not None:
                    detail.update(corroborated)
                    detail["supported"] = False
                    statement = ("the authorized request left derived response "
                                 "facts but no trusted retention record; the "
                                 "facts are preserved as inconclusive evidence")
                    kind = "inconclusive"
                    confidence = "derived"
                elif transport_requests > 0:
                    statement = ("the authorized request completed without "
                                 "retained response evidence (absorbed from "
                                 "the runner-returned ledger)")
                    kind = "inconclusive"
                    confidence = "derived"
                else:
                    statement = ("the authorized execution attempt was "
                                 "interrupted before transport completion "
                                 "could be established; no request cost or "
                                 "completed observation is inferred")
                    kind = "inconclusive"
                    confidence = "derived"
                    detail["interrupted_attempt"] = True
                    detail["requires_operator_review"] = True
            observation = Observation(
                observation_id="obs-" + _hashlib.sha256(
                    ("%s|%s|%s" % (asset, detail["target_url"],
                                   len(state.observations)))
                    .encode("utf-8")).hexdigest()[:20],
                asset=asset,
                capability_id=str(approval.get("capability_id", "")),
                kind=kind, statement=statement,
                provenance="authorized execution (ledger absorption)",
                confidence=confidence,
                request_cost=request_cost,
                detail=detail)
            fingerprint = str(approval.get("fingerprint", ""))
            asset_plan = self._asset_plan(state, asset) or {}
            matching_actions = [dict(action) for action in
                                asset_plan.get("actions") or ()
                                if operation_fingerprint(asset, action) ==
                                fingerprint]
            if len(matching_actions) == 1:
                # Recovery uses the SAME accounting path as live absorption:
                # attempts, parks, capability ceiling, coverage, request timing,
                # Stage-A coverage and chain analysis all reconcile together.
                state = self._absorb(
                    state, asset, matching_actions[0],
                    self._coverage(state, asset), observation)
                absorbed += 1
                continue
            state.observations = state.observations + (observation,)
            state.budgets["campaign_requests_spent"] = int(
                state.budgets.get("campaign_requests_spent", 0) or 0)                 + request_cost
            if detail.get("interrupted_attempt"):
                # An unknown transport outcome is never auto-replayed.  Close
                # the exact operation as interrupted and require an operator's
                # fresh decision before any new authorization is created.
                fingerprint = str(approval.get("fingerprint", ""))
                asset_plan = self._asset_plan(state, asset) or {}
                for action in asset_plan.get("actions") or ():
                    if operation_fingerprint(asset, action) != fingerprint:
                        continue
                    opid = self._operation_key(state, asset, action)
                    if opid not in state.attempts:
                        state.attempts += (opid,)
                    state.parked = tuple(p for p in state.parked
                                         if str(p.get("opid", "")) != opid)
            # Close the exact recovered operation's park.  The fallback is
            # used when the approval no longer matches exactly one plan
            # action, so the fingerprint (or its waiting_on form) is the
            # durable identity available here.
            state.parked = tuple(
                p for p in state.parked
                if not (str(p.get("asset", "")) == asset and
                        (str(p.get("fingerprint", "") or "") == fingerprint or
                         str(p.get("waiting_on", "") or "") == fingerprint)))
            coverage = next((c for c in state.coverage if c.asset == asset),
                            None)
            if coverage is not None:
                remaining_parks = [
                    p for p in state.parked
                    if str(p.get("asset", "")) == asset]
                if detail.get("interrupted_attempt"):
                    coverage.state = CoverageState.PARTIALLY_ASSESSED.value
                    coverage.waiting_on = ""
                    coverage.note = (
                        "the execution attempt is interrupted and its "
                        "transport outcome is unknown; operator review is "
                        "required before any fresh retry")
                elif remaining_parks:
                    park = remaining_parks[0]
                    coverage.state = (
                        CoverageState.WAITING_INPUT.value
                        if str(park.get("kind", "")) == "input"
                        else CoverageState.WAITING_APPROVAL.value)
                    coverage.waiting_on = str(
                        park.get("waiting_on", "") or "")
                    coverage.note = (
                        "an execution was recovered from the durable ledger; "
                        "other planned operations for this asset still wait "
                        "on the operator")
                elif self._has_unscheduled_work(
                        state, coverage, set(state.attempts)):
                    coverage.state = CoverageState.PARTIALLY_ASSESSED.value
                    coverage.waiting_on = ""
                    coverage.note = (
                        "an execution was recovered from the durable ledger; "
                        "other planned operations for this asset remain "
                        "unscheduled")
                else:
                    coverage.state = _honest_asset_state(state, coverage)
                    coverage.waiting_on = ""
                    coverage.note = (
                        "an execution recovered from the durable ledger "
                        "closed this operation")
            state.events = self._record(state, ({"event": "ledger_execution_absorbed",
                              "asset": asset, "kind": kind,
                              "observation_id": observation.observation_id,
                              "request_cost": request_cost},))
            absorbed += 1
        if absorbed:
            state.chains = self._analyze_chains(state)
            self.bots.repair_applied(
                "repair applied and validated: %d execution(s) recovered "
                "from the durable Phase 31 ledger into the campaign state"
                % absorbed,
                absorbed=absorbed,
                validation="ledger executions absorbed; chains rebuilt")
        return absorbed

    def _reclassify_retained_observations(self, state: SchedulerState
                                          ) -> int:
        """Re-classify observations the old run-time classifier got wrong.

        Before the serialized-retention fix, every live execution whose
        evidence was retained classified ``inconclusive`` at run time,
        because the classifier read the serialized retention result as a
        live object.  The record itself carries the truth: an execution
        whose detail names ``evidence_classification: verified_live``
        with a positive request cost IS a retained observation.  This
        recovery applies the corrected classifier's semantics to such
        records, once per record, with the repair recorded as an event.

        Returns the number of records re-classified.
        """
        repaired = 0
        changed = False
        new_observations = []
        for observation in state.observations:
            if (observation.kind == "inconclusive"
                    and int(observation.request_cost or 0) > 0
                    and str(observation.detail.get(
                        "evidence_classification", "")) == "verified_live"):
                fixed = dataclasses.replace(
                    observation, kind="observation", confidence="observed",
                    statement="the authorized request retained evidence "
                              "(re-classified: the run-time classifier "
                              "read the serialized retention result as a "
                              "live object; the classifier defect is "
                              "fixed in code and this record is repaired "
                              "to match)",
                    detail={**dict(observation.detail),
                            "supported": True,
                            "data_object": observation.capability_id})
                new_observations.append(fixed)
                repaired += 1
                changed = True
                state.events = self._record(state, ({"event": "observation_reclassified",
                                  "observation_id":
                                      observation.observation_id,
                                  "from_kind": "inconclusive",
                                  "to_kind": "observation",
                                  "asset": observation.asset,
                                  "capability_id":
                                      observation.capability_id,
                                  "reason": "the run-time retention "
                                            "classifier read the "
                                            "serialized retention result "
                                            "as a live object; fixed in "
                                            "agent/autonomous_launch.py"},
                                 ))
            elif (observation.kind == "inconclusive"
                    and int(observation.request_cost or 0) > 0
                    and str(observation.detail.get(
                        "execution_class", "")) ==
                    "class_3_target_facing_execution"
                    and str(observation.detail.get(
                        "absorption", "")) ==
                    "recovered from the durable Phase 31 ledger"
                    and self._ledger_now_retains(
                        str(observation.detail.get("ledger_root", "")),
                        target=str(observation.detail.get(
                            "target_url", "")))):
                # The second shape of the same defect: a ledger-recovery
                # absorption read the ledger BEFORE the execution's own
                # ``evidence_retained`` event landed.  The request had
                # already produced the durable response observation, but
                # the snapshot it classified from did not name it, so a
                # real observation was recorded as ``inconclusive`` and
                # the idempotence guard then blocked the correct record
                # from ever being absorbed.  The ledger is the durable
                # truth and it now names the retention, so the recovery
                # reads it again and repairs the record -- the differential
                # derivation can then anchor on this asset's own baseline
                # (the Coinbase ``prime.coinbase.com`` case, 2026-11-02).
                fixed = dataclasses.replace(
                    observation, kind="observation", confidence="observed",
                    statement="the authorized request retained evidence "
                              "(re-classified: the ledger recovery absorbed "
                              "a stale snapshot, before the execution's "
                              "own evidence_retained event landed)",
                    detail={**dict(observation.detail),
                            "evidence_classification": "verified_live",
                            "runner_status": "verified_live",
                            "supported": True,
                            "data_object": observation.capability_id,
                            "reclassified_from_stale_ledger_snapshot": True})
                new_observations.append(fixed)
                repaired += 1
                changed = True
                state.events = self._record(state, ({"event": "observation_reclassified",
                                  "observation_id":
                                      observation.observation_id,
                                  "from_kind": "inconclusive",
                                  "to_kind": "observation",
                                  "asset": observation.asset,
                                  "capability_id":
                                      observation.capability_id,
                                  "reason": "the ledger recovery absorbed a "
                                            "stale snapshot before the "
                                            "execution's own "
                                            "evidence_retained event "
                                            "landed; repaired in "
                                            "agent/campaign_scheduler.py"},
                                 ))
            else:
                new_observations.append(observation)
        if changed:
            state.observations = tuple(new_observations)
            state.chains = self._analyze_chains(state)
            self.bots.repair_applied(
                "repair applied and validated: %d retained observation(s) "
                "re-classified (the old run-time classifier defect); the "
                "chains were rebuilt over the corrected evidence"
                % repaired, repaired=repaired,
                validation="observations re-classified, chains rebuilt")
        return repaired

    @staticmethod
    def _ledger_now_retains(ledger_root: str, *,
                            target: str = "") -> bool:
        """Does this root's DURABLE record now name a retention?

        The ledger-recovery absorption classifies an absorbed execution
        from the ``evidence_retained`` events it can see.  A snapshot read
        before the execution's own retention event landed yields a record
        the durable record contradicts; this re-reads the durable record
        and answers the question it now asks, so the repair bot can
        correct such a record.

        Two durable sources answer it, because the execution path writes
        both and either can survive a crash that loses the other: the
        campaign ledger's ``evidence_retained`` event, and the derived
        response observation persisted under the root.  An execution
        whose ledger names no retention AND whose root carries no
        response observation retained nothing, and stays inconclusive:
        the repair never manufactures evidence.
        """
        from pathlib import Path as _Path

        root = _Path(str(ledger_root or ""))
        if not root.is_dir():
            return False
        if any(str(event.get("kind", "")) == "evidence_retained"
               for event in _verified_ledger_events(root)):
            return True
        # A response artifact alone is not a trusted retention event.  It can
        # corroborate transport, but it cannot promote an inconclusive record
        # to supported evidence on a later pass.
        return False

    def _rearm_unwired_approved_operations(self, state: SchedulerState
                                          ) -> int:
        """Re-drive approved operations whose execution attempt was an
        honest no-wire refusal.

        An approved operation whose only observation recorded zero
        requests and the missing prepared root never touched the wire:
        the recorded approval stands, no budget was spent, and the
        operation resumes from its checkpoint instead of the campaign
        silently losing the operator's decision.  A no-wire refusal is
        not an executed operation, so the dedup does not apply.

        Returns the number of operations re-armed.
        """
        rearmed = 0
        for approval in state.approvals:
            if approval.get("status") != "approved":
                continue
            fingerprint = str(approval.get("fingerprint", ""))
            asset = str(approval.get("asset", ""))
            capability = str(approval.get("capability_id", ""))
            if not fingerprint or not asset:
                continue
            coverage = next(
                (c for c in state.coverage if c.asset == asset), None)
            if coverage is None or coverage.state not in _TERMINAL_COVERAGE:
                continue
            # The waiting_on pointer is not required: a settle closes a
            # terminal asset and clears it, and the operator's approval
            # still stands.  The zero-request marker below is what proves
            # the operation never ran.
            # The zero-request infrastructure refusals: the operation
            # never reached the wire, so the approval stands and the
            # operation is re-drivable.  A scope or policy refusal is NOT
            # in this class -- its coverage state is terminal by design.
            _NOWIRE_MARKERS = ("no prepared campaign root",
                               "the engine's own gates refused the "
                               "operation: selection_refused",
                               "the engine's authorization route refused "
                               "the operation")
            asset_plan = self._asset_plan(state, asset) or {}
            candidates = [dict(candidate) for candidate in
                          asset_plan.get("actions") or ()
                          if str(candidate.get("capability_id", "")) == capability]
            identity = next((self._operation_key(state, asset, candidate)
                             for candidate in candidates
                             if operation_fingerprint(asset, candidate) ==
                             fingerprint), "")
            if not identity:
                continue
            no_wire = any(
                o.asset == asset and o.capability_id == capability
                and o.kind == "inconclusive"
                and int(o.request_cost or 0) == 0
                and (str((o.detail or {}).get("operation_id", "")) == identity
                     or (not (o.detail or {}).get("operation_id")
                         and len(candidates) == 1))
                and any(str(o.statement).startswith(m)
                        for m in _NOWIRE_MARKERS)
                for o in state.observations)
            if not no_wire:
                continue
            # The ledger is the record of what actually ran: a completed
            # execution under this approval is a DONE operation, not a
            # re-armable refusal -- re-arming it would oscillate against
            # the engine's one-shot replay protection forever.
            if self._approval_executed(state, approval):
                coverage.state =                     CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value
                coverage.waiting_on = ""
                coverage.note = ("the durable ledger records this "
                                 "operation's execution; the campaign "
                                 "state is reconciled to it")
                # The park record for this executed operation is closed:
                # leaving it parked would occupy every iteration of the
                # loop with a refusal for work the engine already did.
                state.parked = tuple(
                    p for p in state.parked
                    if str(p.get("fingerprint", "") or
                           p.get("waiting_on", "")) != fingerprint)
                continue
            # Clear ONLY the exact no-wire operation.  Principal A's executed
            # attempt and its real cost must remain intact when principal B is
            # re-armed.  Recompute the shared ceiling from actual evidence.
            if identity in set(state.attempts):
                state.attempts = tuple(
                    a for a in state.attempts if a != identity)
            capability_key = self._capability_key(asset, capability)
            actual_cost = sum(int(o.request_cost or 0)
                              for o in state.observations
                              if o.asset == asset
                              and o.capability_id == capability)
            state.capability_requests = {
                **state.capability_requests, capability_key: actual_cost}
            coverage.state = CoverageState.PARTIALLY_ASSESSED.value
            coverage.waiting_on = ""
            coverage.note = ("the approved operation's execution attempt "
                             "never reached the wire (0 requests); it "
                             "resumes from its checkpoint with the "
                             "recorded approval standing")
            state.events = self._record(state, ({"event": "approved_operation_rearmed",
                              "asset": asset,
                              "capability_id": capability,
                              "fingerprint": fingerprint},))
            self.bots.repair_applied(
                "repair applied and validated: the no-wire approved "
                "operation on %s was re-armed (identity cleared, ceiling "
                "ledger restored, coverage schedulable)" % asset,
                asset=asset, capability_id=capability,
                fingerprint=fingerprint, validation="coverage re-armed")
            rearmed += 1
        return rearmed

    def _iterate(self, state: SchedulerState) -> SchedulerState:
        """One scheduling step.  Deterministic; every effect is recorded."""
        if self.worker_id and self._lease_token:
            from agent.worker_lease import WorkerLease
            if not WorkerLease(
                    self.root, campaign_id=self.campaign_id,
                    current_epoch=self._clock,
                    pid_alive=lambda pid: _pid_alive(pid)).owns_generation(
                        self.worker_id, self._lease_token):
                state.events = self._record(state, ({
                    "event": "worker_lease_fenced",
                    "worker_id": self.worker_id,
                    "at": _utc_now(),
                },))
                # Name the current holder when the record is readable: a
                # fencing stop that says only "your generation is stale" leaves
                # the operator unable to tell who took the campaign.
                current = str((self.lease_holder() or {}).get("worker_id", ""))
                detail = ("this worker's lease generation is no longer "
                          "current; it stopped before mutating the campaign")
                if current:
                    detail += " (the campaign lease is held by %r)" % current
                return self._finish(
                    state, CampaignStatus.STOPPED, detail)
        if self.worker_id:
            held = self.lease_holder() or {}
            holder = str(held.get("worker_id", ""))
            if holder and holder != self.worker_id:
                fresh = float(held.get("lease_until", 0.0) or 0.0) > \
                    float(self._clock())
                holder_pid = int(held.get("owner_pid", 0) or 0)
                if fresh and (not holder_pid or _pid_alive(holder_pid)):
                    # Another live worker took the campaign over: this
                    # instance stops rather than double-running it.  No
                    # executed operation is duplicated -- the attempts
                    # ledger and the Phase 31 one-shot ledger each refuse
                    # repeats independently.
                    state.events = self._record(state, ({"event": "campaign_taken_over",
                                      "by": holder,
                                      "at": _utc_now()},))
                    return self._finish(
                        state, CampaignStatus.STOPPED,
                        "the campaign was taken over by worker %r; this "
                        "worker stopped rather than run it concurrently"
                        % holder)
        state.iterations += 1
        state.updated_utc = _utc_now()
        # The evidence-convergence pass: both recoveries run whenever the
        # campaign would otherwise have NOTHING to schedule.  That is the
        # only moment they can change the outcome -- a recovered execution
        # is new knowledge that may unblock a park or close an asset -- and
        # it costs nothing while work is flowing.
        #
        # Gating this behind a once-per-campaign flag looked equivalent and
        # was not: a supervisor-driven campaign only ever calls ``run()``,
        # never ``resume()``, so the flag made the recovery run exactly
        # once across every future supervisor pass and then never again.
        # A durable ledger that keeps growing (executions absorbed in
        # another process, a crashed absorption) then stayed un-absorbed
        # forever.  Both recoveries are idempotent per record -- the
        # re-classifier repairs a record only when the durable record
        # contradicts its classification, and the ledger absorption is
        # idempotent by (asset, executed target) -- so repeating them is
        # harmless and skipping them is not.
        if self._next_action(state) is None:
            self._reclassify_retained_observations(state)
            self._absorb_ledger_executions(state)
            # The evidence-driven behavioural derivation, on its own durable
            # gate.  It lives inside ``derive_follow_up_pass``, which the
            # campaign reaches only when every asset is terminal -- but a
            # campaign parked on the operator (the normal state once the
            # first pass has run) returns from ``_settle`` before that
            # check, so a parked campaign never derived it at all.  That is
            # how a whole capability ended up disconnected: the live
            # Coinbase campaign had 7 behavioural candidates named by its
            # own retained evidence and zero of them in its plan, because
            # ``follow_up_derived`` was already True from a pass that ran
            # before the behavioural block existed.
            #
            # The derivation is evidence-driven and idempotent (it adds an
            # action only when the retained observation names a behaviour
            # and the contract's own ceiling is unspent), and running it
            # when the campaign would otherwise be idle is exactly when it
            # can add legitimate work.
            # The differential comparison costs zero requests (it reads
            # evidence the campaign already retained) and it is the
            # campaign's own "did the two responses differ" analysis.  It
            # was reachable only from the terminal path, so a PARKED
            # campaign holding two comparable retained observations never
            # recorded its verdict at all -- the live Insightly campaign
            # had both a 302 and its evidence-parameter counterpart and
            # still showed zero differential results.  It is idempotent:
            # it re-derives its facts from the observations themselves.
            state = self._compare_captured_observations(state)
            # The full evidence-driven follow-up pass, on the same anchored
            # cursor as the behavioural pass and on the same idle path.  It
            # used to be reachable only from ``_settle``'s terminal branch,
            # so a RUNNING campaign never derived: the live Booking.com
            # campaign carried 22,569 candidate edges and zero derived
            # actions.  It stays idempotent -- the pass supersedes its own
            # stale re-run actions rather than duplicating them -- so running
            # it whenever the anchor set grew is safe and is the point.
            if _full_pass_needs_derivation(state):
                self.derive_follow_up_pass(state)
            if _behavioral_needs_derivation(state):
                self._derive_behavioral_follow_ups(state)
            if _reflection_needs_derivation(state):
                self._derive_reflection_context_follow_ups(state)
        state.events = self._record(state, ({"event": "iteration", "index": state.iterations,
                          "at": state.updated_utc},))

        # 1. Continuations first: an action parked on an answered input or a
        #    recorded approval resumes from its checkpoint -- never by
        #    repeating completed work.
        resumed = self._resume_parked(state)
        if resumed is not None:
            return resumed

        # An approved independent reproduction is real work in the same
        # supervisor loop, not a GUI-side executor or a simulator.  Advance at
        # most one attempt before selecting other work.
        advanced = self._advance_verification(state)
        if advanced is not state:
            return advanced

        # 2. The next scheduled action.
        choice = self._next_action(state)
        if choice is None:
            return self._settle(state)
        asset, action, coverage = choice
        execution_class = str(action.get("execution_class", ""))
        state.events = self._record(state, ({"event": "action_selected", "asset": asset,
                          "capability_id": action.get("capability_id", ""),
                          "execution_class": execution_class,
                          "why": self._selection_reason(action)},))

        # 3. The deterministic gates, in fail-closed order.
        refusal = self._gate(state, asset, action, coverage)
        if refusal is not None:
            failure_class, reason = refusal
            return self._record_failure(state, asset, action, failure_class,
                                        reason)

        # 4. The rate limit: a not-yet-allowed asset parks its request and
        #    independent work continues elsewhere.
        allowed, retry_after = self._rate_allows(state, asset)
        if not allowed:
            key = "%s|%s" % (asset, action.get("capability_id", ""))
            if not state.rate_deferred.get(key):
                state.rate_deferred = {
                    **state.rate_deferred,
                    key: float(self._clock()) + float(retry_after)}
            coverage.state = CoverageState.DEFERRED_BUDGET.value
            coverage.failure_class = FailureClass.TRANSIENT.value
            coverage.waiting_on = ""
            coverage.note = ("rate limited: retry after %.1f second(s); the "
                             "campaign is resumable when the window passes"
                             % retry_after)
            state.events = self._record(state, ({"event": "rate_limited", "asset": asset,
                              "retry_after": round(retry_after, 3)},))
            self.bots.guardian(
                "rate window enforced: %s deferred %.1fs (both window "
                "levels bind)" % (asset, retry_after),
                asset=asset, retry_after=round(retry_after, 3))
            return self._settle(state)

        # 5. Execute by class.
        if execution_class == "class_1_offline_research":
            return self._run_offline(state, asset, action, coverage)
        if execution_class == \
                "class_2_preparation_for_authorized_validation":
            return self._park_for_inputs(state, asset, action, coverage)
        if execution_class == "class_3_target_facing_execution":
            return self._prepare_and_approve(state, asset, action, coverage)
        return self._record_failure(
            state, asset, action, FailureClass.INTERNAL_SOFTWARE_DEFECT,
            "the plan carries an unknown execution class %r"
            % execution_class)

    # -- gates ---------------------------------------------------------------

    def _gate(self, state: SchedulerState, asset: str,
              action: Mapping[str, Any], coverage: AssetCoverage
              ) -> Optional[Tuple[FailureClass, str]]:
        """The scheduler's stop gates.  These only ever refuse work."""
        budgets = state.budgets
        limit = int(budgets.get("campaign_request_limit", 0) or 0)
        spent = int(budgets.get("campaign_requests_spent", 0) or 0)
        if limit and spent >= limit:
            self.bots.guardian_refusal(
                "campaign budget bound enforced: %d of %d requests spent"
                % (spent, limit),
                blocker="budget exhausted", spent=spent, limit=limit)
            return (FailureClass.BUDGET_EXHAUSTED,
                    "the campaign's policy-derived request budget is spent "
                    "(%d of %d); nothing further is scheduled"
                    % (spent, limit))
        asset_limit = int(budgets.get("per_asset_limit", 0) or 0)
        if asset_limit and coverage.requests_spent >= asset_limit:
            return (FailureClass.BUDGET_EXHAUSTED,
                    "asset %s has spent its per-asset request budget (%d)"
                    % (asset, asset_limit))
        if self._is_stopped():
            return (FailureClass.CANCELLED, "the global stop was raised")
        return None

    def _rate_allows(self, state: SchedulerState, asset: str
                     ) -> Tuple[bool, float]:
        """The plan's rate policy, enforced on both of its own levels.

        The plan's window is converted into a minimum interval per asset
        (one request per ``window / requests_per_window`` seconds), AND
        the window's global count is enforced across ALL assets:
        ``requests_per_window`` bounds the campaign's requests per
        ``window_seconds`` in total.  The production transport
        additionally keeps its own per-domain bucket; this scheduler's
        bound is deliberately stricter or equal, never looser.
        """
        rate = state.plan.get("budget") or {}
        per_window = int(rate.get("requests_per_window", 4) or 4)
        window = float(rate.get("window_seconds", 60.0) or 60.0)
        if per_window <= 0:
            return False, window
        minimum_interval = window / float(per_window)
        now = self._clock()
        # The GLOBAL bound first: the requests actually made inside the
        # window, across every asset.
        times = tuple(float(t) for t in (state.request_times or ())
                      if now - float(t) < window)
        if len(times) >= per_window:
            oldest = min(times) if times else now
            # Clamped to the window: a deferral longer than the window the
            # entry came from is by construction wrong, and an unclamped one
            # is how a future-dated timestamp (a clock jump, or a
            # monotonic value that survived a reboot) produced an 18-day
            # block.  After one window the oldest entry has expired anyway,
            # so waiting longer than the window can only starve the campaign.
            return False, min(window, max(0.0, window - (now - oldest)))
        recorded = (state.last_request_at or {}).get(asset)
        if recorded is None:
            return True, 0.0
        elapsed = now - float(recorded)
        if elapsed >= minimum_interval:
            return True, 0.0
        # Same clamp for the per-asset interval.
        return False, min(minimum_interval,
                          max(0.0, minimum_interval - elapsed))

    # -- execution paths -------------------------------------------------------

    def _refresh_multi_class(self, state: SchedulerState) -> None:
        """Refresh the durable Stage-A projection from authoritative records."""
        if str(state.plan.get("research_protocol", "")) != "multi-class-v1":
            return
        from agent.multi_class_research import (
            evidence_fingerprint, families_for_action, initial_research_state)
        if not state.research_state:
            state.research_state = initial_research_state(state.plan)
        rows = [dict(row) for row in state.family_coverage]
        by_key = {(str(row.get("asset", "")), str(row.get("family", ""))): row
                  for row in rows}
        previous_operation_ids = {
            (str(row.get("asset", "")), str(row.get("family", ""))):
                list(row.get("operation_ids") or ()) for row in rows}
        for row in rows:
            for field in ("capabilities", "evidence_refs"):
                row[field] = list(row.get(field) or ())
            row["operation_ids"] = []
        parked = {str(p.get("opid", "")): p for p in state.parked}
        operation_outcomes: Dict[str, Any] = {}
        for asset_plan in state.plan.get("assets") or ():
            asset = str(asset_plan.get("asset", ""))
            for action in asset_plan.get("actions") or ():
                operation_id = self._operation_key(state, asset, action)
                capability = str(action.get("capability_id", ""))
                candidates = [o for o in state.observations
                              if o.asset == asset
                              and o.capability_id == capability]
                direct = [o for o in candidates
                          if str((o.detail or {}).get(
                              "operation_id", "")) == operation_id]
                if direct:
                    operation_outcomes[operation_id] = direct[-1]
                else:
                    execution_class = str(action.get("execution_class", ""))
                    resolved = dict(action.get("resolved_inputs") or {})
                    compatible = [o for o in candidates
                                  if str((o.detail or {}).get(
                                      "execution_class", "")) == execution_class
                                  and dict((o.detail or {}).get(
                                      "resolved_inputs") or {}) == resolved]
                    if not compatible:
                        compatible = [o for o in candidates
                                      if str((o.detail or {}).get(
                                          "execution_class", "")) ==
                                      execution_class]
                    if len(compatible) == 1:
                        operation_outcomes[operation_id] = compatible[0]
                for family in families_for_action(action):
                    key = (asset, family)
                    row = by_key.get(key)
                    if row is None:
                        row = {
                            "schema_version": "bbh-multi-class-coverage-v1",
                            "coverage_id": "fcov-" + hashlib.sha256(
                                ("%s|%s|%s" % (
                                    state.program_id, asset, family))
                                .encode("utf-8")).hexdigest()[:20],
                            "asset": asset, "family": family,
                            "status": "pending", "applicability": dict(
                                action.get("applicability") or {}),
                            "capabilities": [], "operation_ids": [],
                            "evidence_refs": [], "request_cost": 0,
                            "blocker": "", "remediation": "",
                        }
                        by_key[key] = row
                        rows.append(row)
                    if operation_id not in row["operation_ids"]:
                        row["operation_ids"].append(operation_id)
                    capability = str(action.get("capability_id", ""))
                    if capability not in row["capabilities"]:
                        row["capabilities"].append(capability)
        for row in rows:
            key = (str(row.get("asset", "")), str(row.get("family", "")))
            current_ids = set(row.get("operation_ids") or ())
            row["superseded_operation_ids"] = [
                opid for opid in previous_operation_ids.get(key, ())
                if opid not in current_ids]
            operation_ids = list(row.get("operation_ids") or ())
            waiting = [parked[opid] for opid in operation_ids if opid in parked]
            capability_id = str((row.get("capabilities") or [""])[0])
            ceiling_blocked = [
                opid for opid in operation_ids
                if opid not in set(state.attempts)
                and self._ceiling_reached(
                    state, str(row.get("asset", "")), capability_id)]
            row["ceiling_blocked_operation_ids"] = ceiling_blocked
            incomplete = [opid for opid in operation_ids
                          if opid not in set(state.attempts)
                          and opid not in ceiling_blocked]
            if ceiling_blocked and not incomplete and not any(
                    opid in set(state.attempts) for opid in operation_ids):
                row["status"] = "blocked"
                row["blocker"] = "the capability request ceiling is already spent"
                row["remediation"] = "the excess operation is not scheduled; review alternative evidence-backed work"
            if incomplete and waiting:
                row["status"] = "awaiting_operator"
                row["blocker"] = "; ".join(sorted({
                    str(p.get("kind", "operator input")) for p in waiting}))
                row["remediation"] = (
                    "answer the named input or approve the exact fingerprint-bound operation")
            elif incomplete:
                row["status"] = "pending"
                row["blocker"] = ""
                row["remediation"] = ""
            elif operation_ids:
                outcomes = [operation_outcomes.get(opid)
                            for opid in operation_ids]
                if any(outcome is None for outcome in outcomes):
                    row["status"] = "failed"
                    row["blocker"] = "an attempted operation has no attributable outcome"
                    row["remediation"] = "review recovery; no completed test is claimed"
                elif any(int(outcome.request_cost or 0) > 0
                         for outcome in outcomes):
                    target_outcomes = [outcome for outcome in outcomes
                                       if str((outcome.detail or {}).get(
                                           "execution_class", "")) !=
                                       "class_1_offline_research"]
                    if all(outcome.kind == "observation"
                           for outcome in target_outcomes) and not any(
                               _response_is_incomparable(outcome)
                               for outcome in target_outcomes):
                        row["status"] = "completed"
                        row["blocker"] = ""
                        row["remediation"] = ""
                    elif any(_response_is_incomparable(outcome)
                             for outcome in target_outcomes):
                        row["status"] = "inconclusive"
                        row["blocker"] = (
                            "a transport, rate-limit or HTTP error response is "
                            "not comparable application evidence")
                        row["remediation"] = (
                            "retest through an endpoint that returns a "
                            "comparable application response")
                    else:
                        row["status"] = "inconclusive"
                        row["blocker"] = "not every target-facing operation retained a supported observation"
                        row["remediation"] = "review the negative, inconclusive or hypothesis-only outcomes"
                elif all(str((outcome.detail or {}).get(
                        "execution_class", "")) ==
                        "class_1_offline_research" for outcome in outcomes):
                    row["status"] = "hypothesis_only"
                    row["blocker"] = "only offline hypothesis analysis was possible"
                    row["remediation"] = "an exact authorized operation is still required"
                else:
                    row["status"] = "failed"
                    row["blocker"] = "the operation did not reach target-facing analysis"
                    row["remediation"] = "review the recorded refusal; no request or completed test is claimed"

        evidence_by_family: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        for observation in state.observations:
            detail = dict(observation.detail or {})
            family_evidence = dict(detail.get("family_evidence") or {})
            evidence_id = str(family_evidence.get("evidence_id", ""))
            results = list(family_evidence.get("results") or ())
            for result in results:
                family = str(result.get("family", ""))
                if not family:
                    continue
                projection = dict(result)
                if _response_is_incomparable(observation):
                    projection.update({
                        "status": "inconclusive",
                        "indicator_observed": False,
                        "vulnerability_demonstrated": False,
                        "independently_verified": False,
                        "reason": ("a transport, rate-limit or HTTP error "
                                   "response is not comparable application "
                                   "evidence"),
                    })
                key = (observation.asset, family)
                evidence_by_family.setdefault(key, []).append(projection)
                row = by_key.get(key)
                if row is None:
                    row = {
                        "schema_version": "bbh-multi-class-coverage-v1",
                        "coverage_id": "fcov-" + hashlib.sha256(
                            ("%s|%s|%s" % (
                                state.program_id, observation.asset, family))
                            .encode("utf-8")).hexdigest()[:20],
                        "asset": observation.asset, "family": family,
                        "status": ("completed" if observation.kind ==
                                   "observation" and int(
                                       observation.request_cost or 0) > 0
                                   and not _response_is_incomparable(
                                       observation)
                                   else "inconclusive"),
                        "applicability": {
                            "applicable": True,
                            "reason": "an authorized operation produced analyzer-applicable evidence"},
                        "capabilities": [observation.capability_id],
                        "operation_ids": [], "evidence_refs": [],
                        "request_cost": 0, "blocker": "", "remediation": "",
                    }
                    by_key[key] = row
                    rows.append(row)
                if evidence_id and evidence_id not in row["evidence_refs"]:
                    row["evidence_refs"].append(evidence_id)
            # Scripted/offline collaborators may provide family metadata without
            # the production analyzer artifact.  It remains useful evidence but
            # is not treated as a real target observation without request cost.
            for family in detail.get("vulnerability_families") or ():
                key = (observation.asset, str(family))
                row = by_key.get(key)
                if row is not None and observation.observation_id not in \
                        row["evidence_refs"]:
                    row["evidence_refs"].append(observation.observation_id)
        for key, results in evidence_by_family.items():
            row = by_key[key]
            statuses = {str(result.get("status", "")) for result in results}
            row["indicator_count"] = sum(
                1 for result in results
                if result.get("status") == "indicator_observed")
            if "indicator_observed" in statuses:
                evidence_status = "indicator_observed"
            elif statuses == {"not_indicated"}:
                evidence_status = "not_indicated"
            elif statuses == {"inconclusive"}:
                evidence_status = "inconclusive"
            elif statuses == {"unsupported"}:
                evidence_status = "unsupported"
            else:
                evidence_status = "partial"
            row["evidence_status"] = evidence_status
            row["vulnerability_demonstrated"] = False
            row["independently_verified"] = False
            if row.get("status") == "pending" and not row.get("operation_ids"):
                row["status"] = "inconclusive"
        for row in rows:
            row["request_cost"] = sum(
                int(o.request_cost or 0) for o in state.observations
                if o.asset == row.get("asset")
                and (row.get("family") in (o.detail or {}).get(
                    "vulnerability_families", ())
                     or any(str(r.get("family", "")) == row.get("family")
                            for r in ((o.detail or {}).get(
                                "family_evidence") or {}).get("results", ()))))
        state.family_coverage = tuple(rows)
        pending = sum(1 for row in rows if row.get("status") == "pending")
        waiting_operator = sum(1 for row in rows
                               if row.get("status") == "awaiting_operator")
        hard_blocked = sum(1 for row in rows if row.get("status") == "blocked")
        completed = sum(1 for row in rows
                        if row.get("status") == "completed")
        stage_a_status = ("researching" if pending else
                          "awaiting_operator" if waiting_operator else "quiescent")
        state.research_state["stage_a"] = {
            "status": stage_a_status, "completed_families": completed,
            "pending_families": pending,
            "blocked_families": waiting_operator + hard_blocked,
            "family_count": len(rows),
        }
        stage_b = dict(state.research_state.get("stage_b") or {})
        current = evidence_fingerprint(state.observations)
        stage_b["current_input_fingerprint"] = current
        if stage_b.get("last_completed_fingerprint") != current:
            stage_b["status"] = "pending"
            stage_b["final"] = False
        state.research_state["stage_b"] = stage_b

    def _converge_multi_class(self, state: SchedulerState) -> None:
        """Run final Stage-B correlation once Stage A is quiescent."""
        if str(state.plan.get("research_protocol", "")) != "multi-class-v1":
            return
        self._refresh_multi_class(state)
        stage_a = state.research_state.get("stage_a") or {}
        stage_b = state.research_state.get("stage_b") or {}
        if stage_a.get("status") not in ("quiescent", "awaiting_operator"):
            return
        if stage_b.get("current_input_fingerprint") == stage_b.get(
                "last_completed_fingerprint") and \
                stage_b.get("status") == "complete" and stage_b.get("final"):
            return
        # The same evidence can need FINALIZATION after an earlier incremental
        # pass: Stage A may have become quiescent without changing its digest.
        state.chains = self._analyze_chains(state)

    def _run_offline(self, state: SchedulerState, asset: str,
                     action: Mapping[str, Any], coverage: AssetCoverage
                     ) -> SchedulerState:
        prior_evidence = [{
            "observation_id": o.observation_id,
            "capability_id": o.capability_id,
            "kind": o.kind,
            "family_evidence": dict((o.detail or {}).get(
                "family_evidence") or {}),
        } for o in state.observations if o.asset == asset]
        step = self.collaborators.offline_research(
            asset, action, {"campaign_id": state.campaign_id,
                            "mode": state.mode,
                            "research_protocol": str(state.plan.get(
                                "research_protocol", "")),
                            "asset_family_evidence": prior_evidence})
        observation = Observation(
            observation_id=self._observation_id(state, asset, action),
            asset=asset, capability_id=str(action.get("capability_id", "")),
            kind=str(step.kind), statement=str(step.statement),
            provenance=str(step.provenance or "deterministic offline step"),
            confidence=str(step.confidence),
            request_cost=int(step.request_cost),
            detail={"execution_class": "class_1_offline_research",
                    **dict(step.detail)})
        return self._absorb(state, asset, action, coverage, observation)

    def _park_for_inputs(self, state: SchedulerState, asset: str,
                         action: Mapping[str, Any], coverage: AssetCoverage
                         ) -> SchedulerState:
        needed = [str(x) for x in action.get("inputs_needed") or ()]
        if not needed:
            return self._record_failure(
                state, asset, action, FailureClass.INTERNAL_SOFTWARE_DEFECT,
                "a preparation action names no missing input")
        request_id = self.collaborators.raise_input(
            asset=asset, action=action,
            question=("supply the research input(s) the %s contract needs "
                      "for %s: %s" % (action.get("capability_id", ""), asset,
                                      ", ".join(needed))),
            reason=("the capability's declared form has no documented "
                    "default for %s, and the planner refused to invent one"
                    % ", ".join(needed)),
            metadata={"asset": asset,
                      "capability_id": action.get("capability_id", ""),
                      "inputs_needed": needed})
        coverage.state = CoverageState.WAITING_INPUT.value
        coverage.waiting_on = request_id
        request = {"request_id": request_id, "asset": asset,
                   "capability_id": str(action.get("capability_id", "")),
                   "question_kind": "missing_research_input",
                   "status": "pending", "inputs_needed": needed}
        if not any(str(r.get("request_id", "")) == request_id
                   for r in state.input_requests):
            state.input_requests += (request,)
            state.events = self._record(state, ({"event": "input_requested",
                                      "asset": asset,
                                      "request_id": request_id,
                                      "inputs_needed": needed},))
        # The question is shared, but its waiters are not: principal A and B
        # retain separate operation identities and resume independently.
        state.parked += ({"opid": self._operation_key(state, asset, action),
                          "asset": asset,
                          "capability_id": str(
                              action.get("capability_id", "")),
                          "waiting_on": request_id,
                          "kind": "input"},)
        return self._settle(state)

    def _credential_reference_of(self, state: SchedulerState) -> str:
        """The operator's credential reference on record for this campaign.

        A reference, never credential material: the operator supplies the
        opaque name and the existing execution machinery resolves it.  An
        absent or malformed entry is treated as absent -- the campaign
        asks again rather than assuming an authority it does not have.
        """
        recorded = (state.plan or {}).get("operator_credential_reference")
        if not isinstance(recorded, Mapping):
            return ""
        return str(recorded.get("credential_reference", "") or "").strip()

    def _principal_reference_of(self, state: SchedulerState,
                               action: Mapping[str, Any]) -> str:
        """The credential reference THIS operation's principal runs under.

        A principal differential is two authorized single-request operations:
        principal A runs under the campaign's own reference, principal B under
        the reference the operator named for it.  Which one an action IS comes
        from its own resolved inputs (the planner marks the second), so the
        same capability on the same asset executes twice under two different
        authorities instead of once under one.

        An operator who has not named the second principal yet gets the
        campaign reference -- and the action is class_2 waiting for that input,
        so it never executes without it.
        """
        # The principal comes from the action's own objective -- the marker
        # the planner wrote and the operator sees -- never from a resolved
        # input, because resolved inputs are values the operator approves and
        # nothing here may invent one.
        #
        # The request half of a split capability is the one the operator's
        # second principal runs; its offline half keeps the plain objective.
        # Marking both halves the same way made principal A run under the
        # second principal's reference, which is not a differential either.
        objective = str(action.get("objective", ""))
        if "operator-approved request" in objective:
            # The operator's answer travels two ways and both are read: the
            # request that asked for it, and the plan action the answer filled.
            # Reading only the request lost the reference whenever the answer
            # had already been written into the plan, which is what
            # ``answer_input`` does for a missing research input -- so the
            # second principal ran with no authority at all.
            second = second_principal_reference_from_requests(
                state.input_requests)
            if not second:
                resolved = action.get("resolved_inputs") or {}
                second = str(resolved.get("second_principal_reference",
                                          "") or "").strip()
            if second:
                return second
        return self._credential_reference_of(state)

    def _reconcile_parked_coverage(self, state: SchedulerState) -> int:
        """An asset with parked work cannot wear an 'assessed' rollup.

        The ledger-recovery fallback used to set the whole asset to
        ``assessed_no_supported_finding`` after absorbing one execution,
        leaving its per-operation park records untouched.  The asset summary
        then contradicted the still-waiting questions.  This reads the
        authoritative park records and restores the waiting rollup; a
        confirmed finding or an evidence-gated candidate still wins.
        """
        changed = 0
        for coverage in state.coverage:
            parks = [p for p in state.parked
                     if str(p.get("asset", "")) == coverage.asset]
            if not parks:
                continue
            if coverage.state in (
                    CoverageState.CONFIRMED_FINDING.value,
                    CoverageState.CANDIDATE_REQUIRES_EVIDENCE.value):
                continue
            wants_input = any(str(p.get("kind", "")) == "input"
                              for p in parks)
            desired = (CoverageState.WAITING_INPUT.value if wants_input
                       else CoverageState.WAITING_APPROVAL.value)
            waiting_on = str(parks[0].get("waiting_on", "") or "")
            if coverage.state != desired or \
                    str(coverage.waiting_on or "") != waiting_on:
                coverage.state = desired
                coverage.waiting_on = waiting_on
                coverage.note = (
                    "parked operations remain; the asset is not fully "
                    "assessed, and completed work is not proof of security, "
                    "until the operator resolves them")
                changed += 1
        return changed

    def _coverage_is_waiting(self, state: SchedulerState,
                             coverage: AssetCoverage) -> bool:
        """Does this asset's summary still name an unresolved blocker?

        An asset can be parked on more than one thing at once -- an approval
        for one of its operations and the operator's credential for another
        -- and the coverage record is a per-asset ROLLUP of those parks, so
        adopting a new blocker must not silently drop the earlier one.  When
        it would, the earlier blocker stays the summary until the operator
        resolves it; the per-operation park records carry the detail either
        way, and the campaign-level ``input_requests`` list is what the
        console reads to show every pending question.
        """
        if coverage.state not in _PARKED_COVERAGE:
            return False
        waiting_on = str(coverage.waiting_on or "")
        if not waiting_on:
            return False
        if any(str(r.get("request_id", "")) == waiting_on
               and str(r.get("status", "")) == "pending"
               for r in state.input_requests):
            return True
        return any(str(a.get("fingerprint", "")) == waiting_on
                   and str(a.get("status", "")) == "pending"
                   for a in state.approvals)

    def _credential_gated(self, action: Mapping[str, Any]) -> bool:
        """Is this operation's capability gated on the operator's credential?

        Only an operation that actually reaches the target can consume a
        credential, so only that kind is gated.  A credential-gated
        capability with no declared target-URL input form is planned as
        offline hypothesis coverage (``requires_request`` is false): it
        observes nothing, and asking the operator for a credential it can
        never use would park the campaign on an input that resolves
        nothing.  ``controlled_authenticated_endpoint_observation`` is
        exactly that shape (credential-gated but no declared input form),
        which is why this guard exists.
        """
        from agent.authorized_operation_capabilities import (
            CAPABILITY_INDEX, CredentialPolicy)
        contract = CAPABILITY_INDEX.get(str(
            action.get("capability_id", "")))
        if contract is None:
            return False
        if contract.credential_policy is CredentialPolicy.NONE:
            return False
        return bool(action.get("requires_request", True))

    def _prepare_and_approve(self, state: SchedulerState, asset: str,
                             action: Mapping[str, Any],
                             coverage: AssetCoverage) -> SchedulerState:
        # (a) The operator's credential reference: a credential-gated
        #     operation cannot be prepared against an authority the
        #     campaign does not have, so the campaign ASKS -- through the
        #     existing input-request path, where the operator fills the
        #     field.  The live Box BB campaign (2026-11-06) never asked,
        #     because the planner skipped credentialed capabilities
        #     entirely; now that it plans them, this is the gate that
        #     makes the question appear.
        if self._credential_gated(action) and                 not self._credential_reference_of(state):
            # Campaign-level: ONE reference serves the whole campaign, so
            # the QUESTION is asked once, not once per asset.  The PARK is
            # per-operation: every asset's gated operation records that IT
            # waits, or ``_next_action`` does not recognise it as parked and
            # re-selects it on every iteration for the rest of the tick.
            # That is not theoretical -- the first version of this block
            # guarded the park with the same condition as the question, and
            # the second asset's operation spun 640 selections deep inside a
            # single bounded tick, which is how this comment came to exist.
            opid = self._operation_key(state, asset, action)
            pending_request = next(
                (r for r in state.input_requests
                 if r.get("question_kind") == "credential_reference"
                 and r.get("status") == "pending"), None)
            if pending_request is None:
                question = ("the %s capability for %s is gated on the "
                            "operator's credential; supply the credential "
                            "reference name"
                            % (action.get("capability_id", ""), asset))
                reason = ("the credential itself stays in the operator's "
                          "secure configuration; the campaign needs only the "
                          "opaque reference name it is stored under")
                request_id = self.collaborators.raise_input(
                    asset="", action={}, question=question, reason=reason,
                    input_type="text", sensitivity="normal",
                    metadata={"purpose": "credential_reference",
                              "capability_id": str(
                                  action.get("capability_id", "")),
                              "fingerprint": opid})
                state.input_requests += (
                    {"request_id": request_id, "asset": "",
                     "capability_id": str(action.get("capability_id", "")),
                     "question_kind": "credential_reference",
                     "status": "pending",
                     "question": question,
                     "reason": reason,
                     "fingerprint": opid},)
                state.events = self._record(state, ({"event": "credential_reference_requested",
                                  "asset": str(asset),
                                  "capability_id": str(
                                      action.get("capability_id", "")),
                                  "request_id": request_id},))
            else:
                request_id = str(pending_request.get("request_id", ""))
            if not any(str(p.get("opid", "")) == opid
                       for p in state.parked):
                state.parked += (
                    {"opid": opid,
                     "asset": asset,
                     "capability_id": str(action.get("capability_id", "")),
                     "waiting_on": request_id,
                     "kind": "input",
                     "purpose": "credential_reference"},)
            if not self._coverage_is_waiting(state, coverage):
                # The summary adopts the credential park only when it is not
                # already naming an unresolved blocker: an asset whose
                # approval is still pending keeps that as its summary, and
                # the credential park is recorded per-operation (and in the
                # campaign's input_requests) either way.
                coverage.state = CoverageState.WAITING_INPUT.value
                coverage.waiting_on = request_id
                coverage.note = ("the operation is gated on the operator's "
                                 "credential reference")
            return self._settle(state)
        # (a) Offline preparation: the exact operation is assembled and its
        #     fingerprint computed.  Preparation issues no request and
        #     creates no authority.
        # The campaign's own credential reference, or the second principal's:
        # preparation binds the reference to the operation it assembles, and a
        # differential that prepared BOTH sides under one reference would
        # execute the same authority twice and establish nothing.
        prepared = self.collaborators.prepare(
            asset, action,
            {"campaign_id": state.campaign_id,
             "credential_reference":
                 self._principal_reference_of(state, action)})
        if not prepared.ok:
            missing = [str(name) for name in dict(
                prepared.detail or {}).get("missing_inputs", ())
                if str(name).strip()]
            if missing:
                # Legacy plans could label a principal operation class 3 before
                # its required second reference was known.  Persist that exact
                # missing-input metadata against the parked operation so the
                # operator's real answers—not placeholders—resume it.
                original = action
                action = dict(action)
                action["inputs_needed"] = missing
                self._replace_action_in_plan(state, asset, original, action)
                return self._park_for_inputs(state, asset, action, coverage)
            return self._record_failure(
                state, asset, action, FailureClass.MISSING_CONFIGURATION,
                "preparation refused: %s" % prepared.refusal)
        fingerprint = str(prepared.operation_fingerprint)
        existing = next((a for a in state.approvals
                         if a.get("fingerprint") == fingerprint), None)
        if existing is None:
            state.approvals += ({"fingerprint": fingerprint, "asset": asset,
                                 "capability_id": str(
                                     action.get("capability_id", "")),
                                 "status": "pending",
                                 "operation": dict(prepared.detail)},)
        elif "root" in dict(prepared.detail):
            # The preparation re-ran for an already-recorded approval (the
            # cross-process recovery): refresh the durable root reference
            # so the issuance seam can find the prepared campaign.  A base
            # collaborator's no-root detail never overwrites a real one.
            refreshed = dict(existing)
            refreshed["operation"] = dict(prepared.detail)
            state.approvals = tuple(
                a if a.get("fingerprint") != fingerprint else refreshed
                for a in state.approvals)
        coverage.state = CoverageState.WAITING_APPROVAL.value
        coverage.waiting_on = fingerprint
        state.parked += ({"opid": self._operation_key(state, asset, action),
                          "asset": asset,
                          "capability_id": str(
                              action.get("capability_id", "")),
                          "waiting_on": fingerprint,
                          "kind": "approval"},)
        state.events = self._record(state, ({"event": "approval_requested", "asset": asset,
                          "fingerprint": fingerprint},))
        # Issuance-on-derivation: when this operation was ALREADY approved
        # (a repair re-scheduled it, or a resumed campaign re-prepared it),
        # its envelope is refreshed NOW -- at scheduling time -- so the
        # campaign never discovers the expiry at the transport.  A
        # first-pass operation carries no recorded issuance yet: the
        # operator's issuance comes first there, and the resume path
        # refreshes it before every execution.
        recorded = next((a for a in state.approvals
                         if a.get("fingerprint") == fingerprint), None)
        if recorded is not None and recorded.get("status") == "approved":
            issuance = self.collaborators.ensure_fresh_issuance(
                asset, action,
                {"campaign_id": state.campaign_id,
                 "approved_operation": recorded.get("operation"),
                 "fingerprint": fingerprint})
            if isinstance(issuance, Mapping) and issuance.get("refreshed"):
                state.events = self._record(state, ({"event": "issuance_refreshed_on_schedule",
                                  "asset": asset,
                                  "fingerprint": fingerprint,
                                  "source": str(issuance.get("source", "")),
                                  "new_expiration_epoch": int(
                                      issuance.get("new_expiration_epoch",
                                                   0) or 0)},))
                self.bots.repair(
                    failure_class="authorization_invalid_or_stale",
                    reason=("the re-scheduled operation's envelope was "
                            "refreshed at derivation time from the "
                            "operator's recorded references"),
                    asset=asset,
                    capability_id=str(action.get("capability_id", "")),
                    outcome_validator=lambda:
                        "issuance refreshed on schedule for %s on %s"
                        % (str(action.get("capability_id", "")), asset))
        self.bots.exploit_waiting(
            "operation prepared, awaiting the operator's exact approval: "
            "%s on %s" % (action.get("capability_id", ""), asset),
            blocker="fingerprint-bound approval required",
            fingerprint=fingerprint, asset=asset,
            capability_id=str(action.get("capability_id", "")))
        return self._settle(state)

    # -- operator interaction ---------------------------------------------------

    def _write_input_answer(self, pending: Mapping[str, Any],
                            supplied: Mapping[str, str]) -> None:
        """Persist an operator answer independently of the campaign state.

        The GUI and supervisor are separate processes.  A supervisor that
        loaded state just before an operator answer can write its stale copy
        afterwards and erase the answer.  This append-only record is replayed
        on load, so the operator's decision survives that race.
        """
        request_id = str(pending.get("request_id", "") or "")
        if not request_id or "/" in request_id or "\\" in request_id \
                or request_id in (".", ".."):
            raise ValueError("the input request id is not a safe file name")
        directory = self.input_answers_dir
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / ("%s.json" % request_id)
        payload = json.dumps({
            "schema_version": "bbh-input-answer-v1",
            "request_id": request_id,
            "question_kind": str(pending.get("question_kind", "")),
            "asset": str(pending.get("asset", "")),
            "capability_id": str(pending.get("capability_id", "")),
            "answers": dict(supplied),
            "answered_utc": _utc_now(),
        }, sort_keys=True, indent=2).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(directory),
                                            prefix=".answer-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _reapply_durable_answers(self, state: SchedulerState) -> int:
        """Replay durable answers over a state copy that lost them."""
        directory = self.input_answers_dir
        if not directory.is_dir():
            return 0
        applied = 0
        for path in sorted(directory.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if str(payload.get("schema_version", "")) != \
                    "bbh-input-answer-v1":
                continue
            request_id = str(payload.get("request_id", "") or "")
            answers = payload.get("answers")
            if not request_id or not isinstance(answers, Mapping):
                continue
            pending = next((r for r in state.input_requests
                            if str(r.get("request_id", "")) == request_id
                            and str(r.get("status", "")) == "pending"), None)
            if pending is None:
                continue
            try:
                self.answer_input(request_id, dict(answers),
                                  advance=False, _state=state,
                                  _persist=False)
            except ValueError:
                # A stale answer that no longer validates stays unapplied;
                # the request remains pending for a fresh operator decision.
                continue
            applied += 1
        return applied

    def answer_input(self, request_id: str,
                     answers: Mapping[str, str], *,
                     advance: bool = True,
                     _state: Optional[SchedulerState] = None,
                     _persist: bool = True) -> SchedulerState:
        """Record an operator answer and resume the parked action.

        The answer is information, not authority: it fills a research input
        the planner could not derive.  A value that looks like a credential
        is refused rather than written into campaign state -- the operator
        supplies secrets through the project's own secure configuration and
        references them by name.  The action resumes from its checkpoint;
        no completed work repeats.
        """
        with self._lock:
            state = _state if _state is not None else self.load_state()
            if state is None:
                raise ValueError("no campaign to answer: %s"
                                 % self.campaign_id)
            pending = next(
                (r for r in state.input_requests
                 if r.get("request_id") == request_id
                 and r.get("status") == "pending"), None)
            if pending is None:
                raise ValueError("no pending input request %s in campaign %s"
                                 % (request_id, self.campaign_id))
            supplied = {str(k): str(v) for k, v in dict(answers).items()}
            for name, value in supplied.items():
                if _looks_like_secret(value):
                    raise ValueError(
                        "the answer for %r looks like a credential, so it "
                        "was not stored. Keep the secret in the project's "
                        "own secure configuration and reference it by name."
                        % name)
            pending["status"] = "answered"
            pending["supplied_answers"] = dict(supplied)
            pending["answer_length"] = sum(len(v) for v in supplied.values())
            if str(pending.get("question_kind", "")) == "fetch_input":
                # The operator's approved fetch input: the exact parameter,
                # URL and asset.  It is research input, not authority; the
                # derivation still runs, the ceiling still binds, and the
                # operator still approves the exact operation.
                asset = str(supplied.get("asset") or
                            pending.get("asset", "")).strip()
                url_key = str(supplied.get("url_key", "")).strip()
                url_value = str(supplied.get("url_value", "")).strip()
                if not asset or not url_key or not url_value:
                    raise ValueError(
                        "the fetch input needs the asset, the url_key and "
                        "the url_value")
                state.plan = {**dict(state.plan),
                              "operator_fetch_input": {
                                  "asset": asset, "url_key": url_key,
                                  "url_value": url_value,
                                  "target_path": str(
                                      supplied.get("target_path",
                                                   "/")).strip() or "/"}}
                state.events = self._record(state, ({"event": "fetch_input_answered",
                                  "asset": asset, "url_key": url_key},))
            if str(pending.get("question_kind", "")) == \
                    "budget_authorization":
                # The operator's explicit budget authorization: the
                # campaign's request limit is raised to the authorized
                # amount (within program policy -- the per-asset and
                # per-action ceilings still bind).
                #
                # The total is read BY NAME, from the key the operator's
                # answers actually use (``authorized_requests`` -- the
                # Campaign Studio and the console label the field "total
                # requests to authorize" -- and ``campaign_total_requests``
                # is the planner's own vocabulary for the same number).
                # Reading it positionally, as this did, took the FIRST value
                # of whatever mapping arrived: a one-key answer happened to
                # work, a non-numeric one crashed with a bare int() parse
                # error, and a multi-key answer silently raised the budget to
                # whichever field the dict happened to order first.  A
                # single-value answer under any other name is still honoured,
                # which is what the API's "whichever key the value arrives
                # under" promise means for existing callers.
                requested_total = None
                for name in ("authorized_requests", "campaign_total_requests"):
                    if name in supplied:
                        requested_total = supplied.get(name)
                        break
                if requested_total is None and len(supplied) == 1:
                    requested_total = next(iter(supplied.values()))
                if requested_total is None:
                    raise ValueError(
                        "the budget authorization needs an "
                        "authorized_requests value: the TOTAL number of "
                        "requests to authorize for this campaign")
                try:
                    authorized = int(str(requested_total).strip())
                except (TypeError, ValueError):
                    raise ValueError(
                        "the budget authorization must be a positive "
                        "integer, not %r" % (requested_total,)) from None
                if authorized <= 0:
                    raise ValueError(
                        "the budget authorization must be a positive "
                        "integer")
                current = int(state.budgets.get(
                    "campaign_request_limit", 0) or 0)
                state.budgets["campaign_request_limit"] = max(
                    current, authorized)
                state.budgets["budget_authorized_by_operator"] = True
                # The per-asset limit is part of the same budget and the
                # same operator authorization.  The mission's objective is
                # exhaustive per-asset investigation, and the planner's
                # conservative default of 2 blocks exactly that: the live
                # Reddit campaign's reflection marker was refused on
                # "asset developers.reddit.com has spent its per-asset
                # request budget (2)" while the campaign total still had
                # 63 requests left.  The answer may carry it, it can only
                # RAISE, and it stays bounded by the program's own policy
                # (this is a campaign budget, not a scope or rate change).
                per_asset = supplied.get("per_asset_requests")
                if per_asset is not None:
                    try:
                        authorized_per_asset = max(1, int(str(per_asset)))
                    except (TypeError, ValueError):
                        authorized_per_asset = 0
                    if authorized_per_asset:
                        current_per_asset = int(state.budgets.get(
                            "per_asset_limit", 0) or 0)
                        state.budgets["per_asset_limit"] = max(
                            current_per_asset, authorized_per_asset)
                        state.events = self._record(state, ({"event":
                                          "per_asset_budget_authorized",
                                          "authorized_per_asset":
                                              authorized_per_asset,
                                          "previous_per_asset":
                                              current_per_asset},))
                state.events = self._record(state, ({"event": "budget_authorized",
                                  "authorized_limit": authorized,
                                  "previous_limit": current},))
            if str(pending.get("question_kind", "")) ==                     "credential_reference":
                # The operator's credential REFERENCE -- an opaque name the
                # credential boundary's own grammar accepts, never the
                # credential itself.  The material stays in the operator's
                # secure configuration and is resolved by the existing
                # execution machinery, so nothing secret-shaped is stored in
                # campaign state.  A reference that does not use the
                # sanctioned grammar is refused rather than guessed at.
                from agent.credential_boundary import (
                    validate_opaque_credential_reference)
                supplied_ref = ""
                for value in supplied.values():
                    candidate = str(value or "").strip()
                    if not candidate:
                        continue
                    try:
                        supplied_ref =                             validate_opaque_credential_reference(candidate)
                    except Exception:
                        raise ValueError(
                            "the credential reference must use the "
                            "sanctioned opaque identifier grammar "
                            "(credential-ref-X, opaque-ref-X, ...); the "
                            "credential itself is never supplied here -- "
                            "it stays in the operator's secure "
                            "configuration")
                if not supplied_ref:
                    raise ValueError(
                        "the credential reference is required; the "
                        "credential itself is supplied through the "
                        "operator's secure configuration, not here")
                state.plan = {**dict(state.plan),
                              "operator_credential_reference": {
                                  "credential_reference": supplied_ref,
                                  "supplied_by": "operator",
                                  "supplied_epoch": int(time.time())}}
                state.events = self._record(state, ({"event": "credential_reference_supplied",
                                  "asset": str(pending.get("asset", "")),
                                  "reference": supplied_ref},))
            if str(pending.get("question_kind", "")) == \
                    "missing_research_input":
                # The operator's answer to the planner's OWN question: the
                # research input a capability's declared form has no default
                # for.  Without this branch the answer was recorded as
                # answered and then read by nobody: ``_resume_parked`` fills
                # the action's resolved inputs from the request's answer, but
                # only the PLAN still carried the stale ``inputs_needed`` list,
                # so the resumed operation re-parked on the same question
                # forever.  The live fixture campaign reached five attempts
                # and zero executions.
                #
                # The plan action is updated in place -- same capability, same
                # objective, the resolved inputs plus the answer -- so the
                # operation identity is unchanged and nothing already done
                # repeats.
                needing = [name for name in supplied
                           if str(name) != "hostname"]
                touched = 0
                capability_id = str(pending.get("capability_id", ""))
                new_assets = []
                for asset_plan in state.plan.get("assets") or ():
                    if str(asset_plan.get("asset", "")) != str(
                            pending.get("asset", "")):
                        new_assets.append(asset_plan)
                        continue
                    actions = []
                    for action in asset_plan.get("actions") or ():
                        if str(action.get("capability_id", "")) != \
                                capability_id:
                            actions.append(action)
                            continue
                        needed = list(action.get("inputs_needed") or ())
                        if not any(n in needed for n in needing):
                            actions.append(action)
                            continue
                        action = dict(action)
                        resolved = dict(action.get("resolved_inputs") or {})
                        for name in needing:
                            if name in needed:
                                resolved[name] = supplied[name]
                        action["resolved_inputs"] = resolved
                        action["inputs_needed"] = [n for n in needed
                                                   if n not in needing]
                        if not action["inputs_needed"] and \
                                action.get("execution_class") == \
                                "class_2_preparation_for_authorized_validation":
                            action["execution_class"] = \
                                "class_3_target_facing_execution"
                            touched += 1
                        actions.append(action)
                    new_assets.append({**dict(asset_plan), "actions": actions})
                state.plan = {**dict(state.plan), "assets": new_assets}
                state.events = self._record(state, ({"event":
                                  "missing_research_input_supplied",
                                  "asset": str(pending.get("asset", "")),
                                  "inputs": sorted(needing),
                                  "operations_now_runnable": touched},))
            if str(pending.get("question_kind", "")) == \
                    "policy_research_handle":
                # The research identification handle is operator identity,
                # not a secret (the program policy requires it in every
                # request header) -- recorded once at the tree level and
                # reused by every campaign for every program.
                for value in supplied.values():
                    cleaned = str(value).strip()
                    if not cleaned or len(cleaned) > 64 \
                            or any(c in cleaned for c in "\r\n"):
                        raise ValueError(
                            "the research handle must be 1-64 characters "
                            "with no line breaks")
                _persist_operator_identity(self.data_dir, supplied)
            if any(str(p.get("waiting_on", "")) == request_id
                   for p in state.parked):
                # The parked operation resumes on the next iteration; the
                # campaign is running again unless nothing else remains.
                state.status = CampaignStatus.RUNNING.value
            state.events = self._record(state, ({"event": "input_answered",
                              "request_id": request_id,
                              "fields": sorted(supplied)},))
            self._write_input_answer(pending, supplied)
            if _persist:
                self._persist(state)
            if advance:
                return self.run()
            return state

    def _write_approval_record(self, fingerprint: str,
                               reference_length: int) -> None:
        """Persist the approval independently of the whole campaign state."""
        if not fingerprint or "/" in fingerprint or "\\" in fingerprint \
                or fingerprint in (".", ".."):
            raise ValueError("the approval fingerprint is not a safe file name")
        directory = self.approvals_recorded_dir
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / ("%s.json" % fingerprint)
        payload = json.dumps({
            "schema_version": "bbh-approval-record-v1",
            "fingerprint": fingerprint,
            "reference_length": int(reference_length),
            "recorded_utc": _utc_now(),
        }, sort_keys=True, indent=2).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(directory),
                                            prefix=".approval-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _reapply_durable_approvals(self, state: SchedulerState) -> int:
        """Replay fingerprinted approvals over a state copy that lost them."""
        directory = self.approvals_recorded_dir
        if not directory.is_dir():
            return 0
        applied = 0
        for path in sorted(directory.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if str(payload.get("schema_version", "")) != \
                    "bbh-approval-record-v1":
                continue
            fingerprint = str(payload.get("fingerprint", "") or "")
            if fingerprint != path.stem:
                continue
            match = next((a for a in state.approvals
                          if str(a.get("fingerprint", "")) == fingerprint
                          and a.get("status") == "pending"), None)
            if match is None:
                continue
            match["status"] = "approved"
            match["reference_length"] = int(
                payload.get("reference_length", 0) or 0)
            if any(str(p.get("waiting_on", "")) == fingerprint
                   for p in state.parked):
                state.status = CampaignStatus.RUNNING.value
            state.events = self._record(state, ({
                "event": "approval_record_reapplied",
                "fingerprint": fingerprint,
            },))
            applied += 1
        return applied

    def record_approval(self, fingerprint: str,
                        reference: str, *, advance: bool = True,
                        _state: Optional[SchedulerState] = None,
                        _persist: bool = True) -> SchedulerState:
        """Record the operator's approval of one exact operation.

        The approval is bound to the operation fingerprint: a mismatched or
        stale fingerprint is refused, so a generic 'approve everything'
        cannot slip a different operation through.  Recording the approval
        permits the gated step to run through the injected collaborator; it
        grants no authority the existing gates do not also check.
        """
        with self._lock:
            state = _state if _state is not None else self.load_state()
            if state is None:
                raise ValueError("no campaign to approve: %s"
                                 % self.campaign_id)
            if not str(reference or "").strip():
                raise ValueError("the operator's approval reference is "
                                 "required; a generic approval cannot stand "
                                 "in for it")
            match = next((a for a in state.approvals
                          if a.get("fingerprint") == fingerprint), None)
            if match is None or match.get("status") != "pending":
                raise ValueError(
                    "no pending operation with fingerprint %s in campaign %s"
                    % (fingerprint, self.campaign_id))
            match["status"] = "approved"
            match["reference_length"] = len(str(reference or ""))
            if any(str(p.get("waiting_on", "")) == fingerprint
                   for p in state.parked):
                # The parked operation stays parked: the next iteration's
                # continuation step resumes it from its checkpoint, and the
                # approval it waits for is now recorded.
                state.status = CampaignStatus.RUNNING.value
            state.events = self._record(state, ({"event": "approval_recorded",
                              "fingerprint": fingerprint},))
            self._write_approval_record(
                fingerprint, len(str(reference or "")))
            if _persist:
                self._persist(state)
            if advance:
                return self.run()
            return state

    def pause(self) -> SchedulerState:
        with self._lock:
            state = self.load_state()
            if state is None:
                raise ValueError("no campaign to pause: %s" % self.campaign_id)
            state.status = CampaignStatus.PAUSED.value
            # The operator's explicit pause is durable intent: a supervisor
            # pass must never override it (only a rate-window deferral is
            # the scheduler's own pause, which the supervisor may clear).
            state.paused_by = "operator"
            state.updated_utc = _utc_now()
            state.events = self._record(state, ({"event": "campaign_paused",
                              "by": "operator",
                              "at": state.updated_utc},))
            self._persist(state)
            return state

    def stop(self, reason: str = "operator stop") -> SchedulerState:
        with self._lock:
            state = self.load_state()
            if state is None:
                raise ValueError("no campaign to stop: %s" % self.campaign_id)
            return self._finish(state, CampaignStatus.STOPPED, reason)

    # -- scheduling -------------------------------------------------------------

    def _selection_reason(self, action: Mapping[str, Any]) -> str:
        """The recorded reason an action was selected -- what actually
        decided the choice.

        An evidence-derived action is selected BY its evidence signal (the
        retained observation the derivation pass anchored on), so the
        reason cites that signal.  Everything else really is plan order.
        The old record wrote the plan-order sentence for every selection,
        including the evidence-derived ones -- a reason that cannot tell
        the two apart is decoration, not a record.
        """
        derived_why = str(action.get("why_selected", "") or "").strip()
        if _is_evidence_derived(action):
            # A missing summary must not relabel an evidence preference as
            # plan order.  Current derivation writers all supply the text;
            # the fallback keeps the recorded decision truthful if one
            # stops doing so.
            return "evidence-derived: %s" % (
                derived_why
                or "the action's selection factors name its evidence signal")
        return _SELECTION_REASON_PLAN_ORDER

    def _next_action(self, state: SchedulerState
                     ) -> Optional[Tuple[str, Dict[str, Any],
                                         AssetCoverage]]:
        """The next (asset, action): offline first, then plan order.

        Selection rules, in order:

        * an action already attempted in this campaign is never repeated,
          even after a restart -- the scheduling half of duplicate
          prevention; the target-facing half is the existing
          mission-execution ledger;
        * parked and terminally-covered assets are skipped, so a task
          waiting for the operator never blocks independent work;
        * an asset's offline (class 1) actions run before any request-issuing
          one, so the campaign starts safe offline research immediately and
          the request that follows is informed by what the offline work
          found;
        * within those constraints, plan order decides the asset.  Within
          an execution class, an evidence-derived validation outranks the
          asset's remaining first-pass actions; otherwise the planner's
          list order decides.  Evidence preference never crosses assets.
        """
        attempted = set(state.attempts)
        parked_ids = {str(p.get("opid", "")) for p in state.parked}
        for coverage in state.coverage:
            asset_parks = [p for p in state.parked
                           if str(p.get("asset", "")) == coverage.asset]
            if asset_parks and coverage.state not in (
                    CoverageState.CONFIRMED_FINDING.value,
                    CoverageState.CANDIDATE_REQUIRES_EVIDENCE.value):
                park = asset_parks[0]
                coverage.state = (
                    CoverageState.WAITING_INPUT.value
                    if str(park.get("kind", "")) == "input"
                    else CoverageState.WAITING_APPROVAL.value)
                coverage.waiting_on = str(park.get("waiting_on", "") or "")
                coverage.note = (
                    "parked operations remain; the asset is not fully "
                    "assessed, and completed work is not proof of security, "
                    "until the operator resolves them")
            if coverage.state in _TERMINAL_COVERAGE:
                # A terminal asset is finished -- UNLESS a later pass
                # derived new work for it.  A validation-stage action
                # derived from evidence the campaign retained AFTER the
                # asset closed (the reflection-context marker on
                # developers.reddit.com, 2026-11-06) is new work, not a
                # repeat of the first pass, so skipping the asset by its
                # coverage state alone stranded it: the action sat in the
                # plan with the campaign reporting complete.
                if not self._has_unscheduled_work(state, coverage,
                                                  attempted):
                    continue
            if coverage.state in _PARKED_COVERAGE and                     not self._parked_ids(state, coverage, attempted,
                                         parked_ids):
                # A parked asset with NO park record left is one a settle
                # closed: its coverage state still says
                # waiting_for_approval/input, but the operations it was
                # waiting for were never re-armed.  The live Box campaign
                # (2026-11-06) sat here reporting complete with eight
                # approved target-facing operations never executed and zero
                # requests spent.  An asset with unexecuted work is not a
                # parked asset; it is an unscheduled one, and it stays
                # schedulable until its work is done.
                if not self._has_unscheduled_work(state, coverage, attempted):
                    continue
            asset_plan = self._asset_plan(state, coverage.asset)
            if asset_plan is None:
                coverage.state = CoverageState.BLOCKED_SCOPE_POLICY.value
                coverage.note = "the asset is not in the plan"
                continue
            offline: List[Dict[str, Any]] = []
            gated: List[Dict[str, Any]] = []
            deferred: List[Dict[str, Any]] = []
            parked: List[Dict[str, Any]] = []
            for action in asset_plan.get("actions") or ():
                key = "%s|%s" % (coverage.asset,
                                 action.get("capability_id", ""))
                identity = self._operation_key(state, coverage.asset, action)
                if identity in attempted:
                    # An equivalent or identical operation already ran (or
                    # was refused) in this campaign: never repeated.
                    continue
                execution_class = str(action.get("execution_class", ""))
                asset_limit = int(state.budgets.get(
                    "per_asset_limit", 0) or 0)
                if execution_class != "class_1_offline_research" and \
                        asset_limit and coverage.requests_spent >= asset_limit:
                    # A spent per-asset budget is a boundary, not a failing
                    # action to select again on every iteration.  Preserve the
                    # one operator decision and let independent assets proceed.
                    self._raise_budget_authorization(
                        state, coverage.asset, action,
                        "asset %s has spent its per-asset request budget (%d)"
                        % (coverage.asset, coverage.requests_spent))
                    continue
                if self._ceiling_reached(state, coverage.asset,
                                         str(action.get(
                                             "capability_id", ""))):
                    # The capability contract's own request ceiling is
                    # reached for this asset: no schedule may exceed it.
                    continue
                if identity in parked_ids:
                    parked.append(action)
                    continue
                if float(state.rate_deferred.get(key, 0.0) or 0.0) > \
                        float(self._clock()):
                    deferred.append(action)
                    continue
                if str(action.get("execution_class", "")) == \
                        "class_1_offline_research":
                    offline.append(action)
                else:
                    gated.append(action)
            if not offline and not gated and not parked and deferred:
                # Every remaining action for this asset waits for its rate
                # window: record the deferral and skip the asset rather
                # than re-selecting it into a retry inside the window.
                wait = max(
                    float(state.rate_deferred.get(
                        "%s|%s" % (coverage.asset,
                                   a.get("capability_id", "")), 0.0) or 0.0)
                    for a in deferred)
                coverage.state = CoverageState.DEFERRED_BUDGET.value
                coverage.failure_class = FailureClass.TRANSIENT.value
                coverage.note = ("rate limited: retry after %.1f second(s); "
                                 "the campaign is resumable when the window "
                                 "passes"
                                 % max(0.0, wait - self._clock()))
                continue
            if offline:
                # Evidence-derived work first within the asset: an action the
                # derivation passes built from this asset's retained
                # observations outranks the asset's remaining first-pass
                # actions.  Deterministic either way (first match in list
                # order); the asset order itself is unchanged plan order.
                chosen = next((a for a in offline
                               if _is_evidence_derived(a)), offline[0])
                return coverage.asset, dict(chosen), coverage
            if gated:
                chosen = next((a for a in gated
                               if _is_evidence_derived(a)), gated[0])
                return coverage.asset, dict(chosen), coverage
            if parked and not offline and not gated:
                # Every remaining action waits on the operator for this
                # asset: the asset's summary state keeps saying so, while
                # the per-operation records say exactly which ones and why.
                continue
            asset_parks = [p for p in state.parked
                           if str(p.get("asset", "")) == coverage.asset]
            if asset_parks:
                # A park record can outlive the exact plan-action identity
                # that created it (a plan refresh or recovery migration).
                # The asset is still waiting on the operator even when no
                # CURRENT action resolves to that park; closing the asset
                # here was the live Whatnot overclaim.
                park = asset_parks[0]
                coverage.state = (
                    CoverageState.WAITING_INPUT.value
                    if str(park.get("kind", "")) == "input"
                    else CoverageState.WAITING_APPROVAL.value)
                coverage.waiting_on = str(park.get("waiting_on", "") or "")
                coverage.note = (
                    "parked operations remain; the asset is not fully "
                    "assessed, and completed work is not proof of security, "
                    "until the operator resolves them")
                continue
            # Every planned action for this asset ran: close it honestly.
            # A confirmed finding is never downgraded by exhaustion, and an
            # asset whose every observation was inconclusive is NOT reported
            # as having produced a negative conclusion -- it is reported as
            # tested with the question unanswered.
            coverage.state = _honest_asset_state(state, coverage)
            coverage.note = (
                "all planned capabilities ran for this asset; the record "
                "shows what was assessed, which is not a statement that the "
                "asset is secure" if coverage.state ==
                CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value else
                "the planned capabilities ran and the responses did not "
                "distinguish the semantic they establish; the question is "
                "unanswered, not answered in the negative")
        return None

    def _rearm_never_executed_attempts(self, state: SchedulerState) -> int:
        """Drop attempt records for operations that never ran.

        An operation identity in ``attempts`` is the campaign's own
        deduplication ledger, and it means "this operation already ran".
        Two campaign-time failures broke that meaning:

        * a BUDGET-refused operation was recorded as attempted even though
          it never reached the transport (fixed in ``_record_failure``);
        * the rewards that preceded that fix left phantom entries behind.

        A phantom is identifiable exactly: the plan still carries the
        action, and no observation for that (asset, capability) has a
        positive request cost -- nothing the operation would have produced.
        Dropping the identity re-arms the operation, which is what the
        live Reddit campaign needed: its reflection marker was refused on
        the per-asset budget, left a phantom, and stayed stranded after
        the operator authorized more budget.

        Returns the number of identities re-armed.  An operation that DID
        run keeps its record: the recovery never un-runs real work.
        """
        # Only a TARGET-FACING operation can be a phantom.  An offline
        # (class 1) action legitimately produces an observation whose
        # request cost is zero, so "no cost-bearing observation" is not a
        # phantom signal for it -- the campaign ran it exactly as planned.
        executed: set = set()
        for observation in state.observations:
            detail = dict(observation.detail or {})
            if int(observation.request_cost or 0) > 0 or \
                    detail.get("interrupted_attempt") or \
                    detail.get("requires_operator_review"):
                # Positive cost is proof of execution; an interrupted attempt
                # is proof that the outcome is UNKNOWN and must not auto-replay.
                executed.add((str(observation.asset),
                              str(observation.capability_id)))
        rearmed = 0
        remaining: List[str] = []
        for identity in state.attempts:
            phantom = False
            for plan_asset in state.plan.get("assets") or ():
                asset = str(plan_asset.get("asset", ""))
                for action in plan_asset.get("actions") or ():
                    if self._operation_key(state, asset, action) != identity:
                        continue
                    if str(action.get("execution_class", "")) !=                             "class_3_target_facing_execution":
                        break
                    capability = str(action.get("capability_id", ""))
                    approval = next((a for a in state.approvals
                                     if str(a.get("fingerprint", "")) ==
                                     operation_fingerprint(asset, action)), None)
                    if approval is None:
                        # Preparation refused before an approval existed.  A
                        # different principal's observation under the same
                        # capability must not make THIS failed action a
                        # completed attempt.
                        phantom = True
                    elif (asset, capability) not in executed:
                        phantom = True
                    break
                if phantom:
                    break
            if phantom:
                rearmed += 1
            else:
                remaining.append(identity)
        if rearmed:
            state.attempts = tuple(remaining)
            state.events = self._record(state, ({"event": "never_executed_attempts_rearmed",
                              "rearmed": rearmed},))
        return rearmed

    def _has_unscheduled_work(self, state: SchedulerState,
                              coverage: AssetCoverage,
                              attempted: set) -> bool:
        """Does this asset carry work not yet attempted?

        ANY unexecuted action keeps an asset open, not only a derived
        validation-stage one.  The live Box campaign (2026-11-06) exposed
        the difference: a first-pass asset runs its OFFLINE capabilities
        first (the scheduler's documented order), those closed the
        coverage as ``assessed_no_supported_finding``, and the skip then
        refused the asset's approved target-facing operations -- so a
        campaign reported complete having issued ZERO requests.  Offline
        work finishing is not the asset finishing.
        """
        asset_plan = self._asset_plan(state, coverage.asset)
        if asset_plan is None:
            return False
        for action in asset_plan.get("actions") or ():
            identity = self._operation_key(state, coverage.asset, action)
            if identity in attempted:
                continue
            return True
        return False

    @staticmethod
    def _operation_key(state: SchedulerState, asset: str,
                       action: Mapping[str, Any]) -> str:
        """The deduplication identity this scheduling would execute.

        The identity is over the operation's meaningful properties -- the
        canonical asset, the capability and its contract, the validated
        input profile, the objective, the validation stage and the
        declared dependencies -- so an equivalent repeat collapses and a
        justified follow-up (a later stage, a new dependency, a different
        input profile) stays distinct.
        """
        from agent.campaign_planner import operation_identity
        return operation_identity(
            campaign_id=state.campaign_id, asset=asset,
            capability_id=str(action.get("capability_id", "")),
            resolved_inputs=dict(action.get("resolved_inputs") or {}),
            objective=str(action.get("objective", "")),
            stage=str(action.get("stage", "initial")),
            dependencies=tuple(action.get("dependencies")
                               or action.get("depends_on") or ()),
            identity_context=str(action.get("identity_context", "")),
            contract_fingerprint=str(
                action.get("contract_fingerprint", "")))

    @staticmethod
    def _capability_key(asset: str, capability_id: str) -> str:
        return "%s|%s" % (asset, capability_id)

    def _parked_ids(self, state: SchedulerState, coverage: AssetCoverage,
                    attempted: Any, parked_ids: Any) -> List[str]:
        """The parked operation identities belonging to one asset."""
        return [str(p.get("opid", ""))
                for p in state.parked
                if str(p.get("asset", "")) == coverage.asset]

    def _ceiling_reached(self, state: SchedulerState, asset: str,
                          capability_id: str) -> bool:
        """Has this contract's own request ceiling been spent on the
        asset?

        The contract limit is a hard property of the capability, not a
        tradeable budget: a campaign cannot schedule a third request of a
        two-request capability by re-describing the operation.
        """
        from agent.campaign_planner import capability_request_ceiling
        key = self._capability_key(asset, capability_id)
        spent = int((state.capability_requests or {}).get(key, 0) or 0)
        return spent >= capability_request_ceiling(capability_id)

    def _asset_plan(self, state: SchedulerState,
                    asset: str) -> Optional[Dict[str, Any]]:
        for row in state.plan.get("assets") or ():
            if str(row.get("asset", "")) == asset:
                return row
        return None

    def _replace_action_in_plan(self, state: SchedulerState, asset: str,
                                original: Mapping[str, Any],
                                updated: Mapping[str, Any]) -> None:
        """Replace exactly one action by its pre-mutation scheduling identity."""
        identity = self._operation_key(state, asset, original)
        for asset_plan in state.plan.get("assets") or ():
            if str(asset_plan.get("asset", "")) != asset:
                continue
            for index, candidate in enumerate(asset_plan.get("actions") or ()):
                if self._operation_key(state, asset, candidate) == identity:
                    asset_plan["actions"][index] = dict(updated)
                    return

    def _park_blocker_resolved(self, state: SchedulerState,
                               park: Mapping[str, Any]) -> bool:
        """Is this park record's blocker resolved, making the record stale?

        A park record is a ledger of what an operation waited FOR, and it
        stays in ``state.parked`` as history after the wait ends.  It must
        not, however, keep driving the campaign's status: a campaign
        reporting ``awaiting_input`` with zero pending input requests is
        not awaiting anything, and a reported state has to be the truthful
        consequence of what the campaign is actually waiting on.

        The live credential flow produces exactly this shape.  One
        campaign-wide ``credential_reference`` question parks one operation
        per asset; the answer advances those operations one iteration at a
        time (``_resume_parked`` resumes one record and returns), so the
        records of the already-resumed operations outlive the question they
        waited on.  Without this filter the whole campaign sat at
        ``awaiting_input`` after a correct answer and needed an extra
        ``resume()`` before any further work happened.
        """
        waiting_on = str(park.get("waiting_on", ""))
        kind = str(park.get("kind", ""))
        if kind == "input":
            # RESOLVED means the request EXISTS and was answered: that is the
            # only state ``_resume_parked`` can advance from.  "Not pending"
            # is not the same thing -- an ABSENT request means the park can
            # never be resumed, and treating it as resolved is what made the
            # campaign spin on the 2026-11-09 Booking.com campaign (the last
            # resumable park was exactly this one).
            requests = [r for r in state.input_requests
                        if str(r.get("request_id", "")) == waiting_on]
            if not requests:
                return False
            return any(str(r.get("status", "")) == "answered"
                       for r in requests)
        if kind == "approval":
            # RESOLVED means the thing it waited for exists in a state that
            # permits the resume: an approval the operator APPROVED.  "Not
            # pending" is not the same thing -- an ABSENT approval means the
            # park can never be resumed, and treating it as resolved is what
            # made the campaign spin: 41 such parks, none of which
            # ``_resume_parked`` could advance, reported resumable forever.
            approvals = [a for a in state.approvals
                         if str(a.get("fingerprint", "")) == waiting_on]
            if not approvals:
                return False
            return any(str(a.get("status", "")) == "approved"
                       for a in approvals)
        # A rate-window deferral names a retry time rather than a request
        # or an approval, so only its own expiry resolves it.
        return False

    def _settle(self, state: SchedulerState) -> SchedulerState:
        """Decide the campaign's status when nothing is schedulable now."""
        if self._next_action(state) is not None:
            # Independent work remains: a parked action never parks the
            # campaign while another asset can still be researched.
            state.status = CampaignStatus.RUNNING.value
            state.events = self._record(state, ({"event": "independent_work_continues",
                              "at": _utc_now()},))
            return state
        self._reconcile_parked_coverage(state)
        # Stage A is quiescent at this point (possibly operator-blocked).  Run
        # the final global correlation through the same engine before any
        # awaiting/terminal report is written.
        self._converge_multi_class(state)
        # A park record whose blocker is already resolved still has work to
        # do, because ``_resume_parked`` advances ONE such record per
        # iteration.  Settling while one exists would park the campaign on
        # a blocker that is gone and strand that operation until some
        # unrelated resume happened to pick it up -- the credential flow
        # hit this: one campaign-wide question parks one operation per
        # asset, the answer advanced the first, and the second sat at a
        # resolved park with the campaign reporting ``awaiting_approval``.
        # A park whose blocker is already resolved is only WORK TO DO when
        # the operation it names has not run.  Once the operation is in the
        # attempts ledger the record is history: keeping it made every stale
        # approval park read as resumable, and the campaign spun for
        # thousands of iterations issuing nothing (67 consecutive
        # rate_limited/resumable_park_pending cycles on the live 2026-11-09
        # Booking.com campaign).  History is closed, not resumed.
        stale = [str(p.get("opid", "")) for p in state.parked
                 if not p.get("retry_after")
                 and self._park_blocker_resolved(state, p)
                 and str(p.get("opid", "")) in set(state.attempts)]
        if stale:
            state.parked = tuple(
                p for p in state.parked
                if str(p.get("opid", "")) not in set(stale))
            state.events = self._record(state, ({"event": "resolved_parks_closed",
                              "operations": stale,
                              "at": _utc_now()},))
        # "Resumable" means a park the NEXT iteration can actually advance.
        # When ANY operation is rate-deferred the campaign is waiting on the
        # transport's window, not on the operator: ``_resume_parked`` re-tries,
        # the window refuses, and returning RUNNING here spins the campaign
        # forever.  The live 2026-11-09 Booking.com campaign ran 67 consecutive
        # rate_limited/resumable_park_pending cycles and >10,000 iterations
        # issuing zero requests, because the campaign's per-asset rate
        # bookkeeping is NOT the constraint the transport enforces (it has a
        # global window too), so a park whose entry had expired still read as
        # resumable.  If anything is rate-deferred, park on the rate window.
        #
        # The deferral test is the DEADLINE, not the presence of the duration.
        # A parked record's ``retry_after`` is a duration in seconds and is
        # never cleared, so testing its presence parked the campaign forever on
        # a window that had long passed: the live campaign held eight parked
        # records with 10.7-15.0 second deferrals while all 67 of its
        # ``rate_deferred`` epoch entries had already expired.  The authority on
        # "is this still deferred" is the epoch the campaign recorded, so that
        # is what is consulted -- and a record whose deadline has passed has its
        # stale duration dropped so the next pass does not re-test it.
        now = float(self._clock())
        cleared = self._clear_expired_deferrals(state.parked, state.rate_deferred)
        if len(cleared) != len(state.parked or ()):
            state.parked = cleared
        deferred_keys = [
            "%s|%s" % (str(p.get("asset", "")), str(p.get("capability_id", "")))
            for p in state.parked if p.get("retry_after")]
        if deferred_keys:
            resumable = []
        else:
            resumable = [
                p for p in state.parked
                if not p.get("retry_after")
                and self._park_blocker_resolved(state, p)
                and float(state.rate_deferred.get(
                    "%s|%s" % (str(p.get("asset", "")),
                               str(p.get("capability_id", ""))), 0.0) or 0.0)
                <= now]
        if resumable:
            state.status = CampaignStatus.RUNNING.value
            state.events = self._record(state, ({"event": "resumable_park_pending",
                              "operations": [str(p.get("opid", ""))
                                             for p in resumable],
                              "at": _utc_now()},))
            return state
        # The parked operations are the truth about what the campaign
        # waits on: an input, an approval, or a rate window.  A campaign
        # with any UNRESOLVED parked operation is resumable, never
        # terminal -- and a record whose blocker is already resolved is
        # not one of them.
        if state.parked:
            deferred = [p for p in state.parked
                        if p.get("retry_after")]
            waiting = [p for p in state.parked
                       if not p.get("retry_after")
                       and not self._park_blocker_resolved(state, p)]
            if deferred or waiting:
                if deferred:
                    state.status = CampaignStatus.PAUSED.value
                    state.paused_by = "rate_window"
                    state.terminal_reason = (
                        "a rate window defers the approved operation(s): "
                        + ", ".join(
                            "%s (retry after %s second(s))"
                            % (str(p.get("asset", "")),
                               p.get("retry_after"))
                            for p in deferred)
                        + ("; and the operator's answer or approval is "
                           "pending for: "
                           + ", ".join(str(p.get("asset", ""))
                                       for p in waiting)
                           if waiting else ""))
                    state.events = self._record(state, ({"event": "rate_window_deferral",
                                      "operations": [
                                          {"asset": str(p.get("asset", "")),
                                           "waiting_on": str(
                                               p.get("waiting_on", "")),
                                           "retry_after": p.get("retry_after")}
                                          for p in deferred],
                                      "resumable": True},))
                    self._write_report(state)
                    return state
                waiting_input = any(str(p.get("kind", "")) == "input"
                                    for p in waiting)
                state.status = (CampaignStatus.AWAITING_INPUT.value
                                if waiting_input
                                else CampaignStatus.AWAITING_APPROVAL.value)
                state.paused_by = ""
                state.terminal_reason = (
                    "every remaining operation waits on the operator: "
                    + ", ".join(dict.fromkeys(
                        "%s (%s)" % (str(p.get("asset", "")),
                                     str(p.get("waiting_on", "")))
                        for p in waiting)))
                state.events = self._record(state, ({"event": "awaiting_operator",
                                  "operations": [
                                      {"asset": str(p.get("asset", "")),
                                       "waiting_on": str(
                                           p.get("waiting_on", "")),
                                       "kind": str(p.get("kind", ""))}
                                      for p in waiting],
                                  "resumable": True},))
                # A parked campaign still has a progress report on disk: the
                # operator can read what has been established so far, and the
                # report is rewritten when the campaign resumes and finishes.
                self._write_report(state)
                return state
        if any(c.state == CoverageState.CONFIRMED_FINDING.value
               for c in state.coverage):
            return self._finish(
                state, CampaignStatus.COMPLETED,
                "the campaign confirmed a supported finding")
        # All first-pass operations are terminal: derive the follow-up
        # pass before going terminal, so the campaign continues with the
        # validation-stage operations the evidence justifies.
        all_terminal = all(
            c.state in _TERMINAL_COVERAGE or
            c.state in _PARKED_COVERAGE or
            c.state == CoverageState.PARTIALLY_ASSESSED.value
            for c in state.coverage)
        if all_terminal:
            if _full_pass_needs_derivation(state):
                # The same anchored cursor as the idle path: a terminal campaign
                # derives once on its way out (and again if evidence grew), and
                # never derives on the strength of a one-shot boolean that an
                # earlier pass had already set.
                self.derive_follow_up_pass(state)
            # A terminal status is honest only when nothing is schedulable.
            # This is the same test this method opens with, and nesting it
            # inside the derivation condition above let a campaign report
            # COMPLETED -- "the campaign's planned work is exhausted" -- while
            # ``_next_action`` still named an unscheduled action that had never
            # run, because no derivation was needed on the way out.  The test is
            # repeated here so the terminal write cannot contradict it.
            if self._next_action(state) is not None:
                state.status = CampaignStatus.RUNNING.value
                state.terminal_reason = ""
                state.events = self._record(state, ({"event": "follow_up_pass_started",
                                          "at": _utc_now()},))
                return state
        # Nothing is schedulable RIGHT NOW, and the reason may be a rate
        # window rather than exhaustion.  ``_next_action`` skips an asset whose
        # remaining actions are rate-deferred, so the campaign legitimately has
        # no work this pass -- but ``DEFERRED_BUDGET`` is in neither
        # ``_TERMINAL_COVERAGE`` nor ``_PARKED_COVERAGE``, so ``all_terminal``
        # above is false and this terminal return was reached anyway.  That
        # reported the campaign's planned work "exhausted" while an authorized
        # operation had never run, and the window later expired with the
        # campaign already terminal.  A deferral is a POSTPONEMENT: the campaign
        # is not finished, and it says so instead of finishing.
        if any(c.state == CoverageState.DEFERRED_BUDGET.value
               for c in state.coverage):
            state.status = CampaignStatus.RUNNING.value
            state.terminal_reason = ""
            state.events = self._record(state, ({"event": "rate_window_deferral",
                              "operations": [
                                  {"asset": str(c.asset),
                                   "waiting_on": str(c.waiting_on or ""),
                                   "note": str(c.note or "")}
                                  for c in state.coverage
                                  if c.state == CoverageState.DEFERRED_BUDGET.value],
                              "resumable": True},))
            self._write_report(state)
            return state
        return self._finish(
            state, CampaignStatus.COMPLETED,
            _completion_reason(state))



    def _finish(self, state: SchedulerState, status: CampaignStatus,
                reason: str) -> SchedulerState:
        state.status = status.value
        state.terminal_reason = reason
        state.updated_utc = _utc_now()
        self.bots.guardian_terminal(
            "campaign reached terminal status: %s"
            % str(status.value if hasattr(status, "value") else status),
            status=str(status.value if hasattr(status, "value")
                       else status),
            reason=str(reason)[:200])
        state.events = self._record(state, ({"event": "campaign_terminal", "status":
                          state.status, "reason": reason,
                          "at": state.updated_utc},))
        self._write_report(state)
        self._persist(state)
        return state

    def _absorb(self, state: SchedulerState, asset: str,
                action: Mapping[str, Any], coverage: AssetCoverage,
                observation: Observation) -> SchedulerState:
        """Record one completed action and re-derive the coverage state."""
        key = self._operation_key(state, asset, action)
        observation = dataclasses.replace(
            observation,
            detail={**dict(observation.detail or {}), "operation_id": key})
        state.observations += (observation,)
        if key not in state.attempts:
            state.attempts += (key,)
        if key in {str(p.get("opid", "")) for p in state.parked}:
            state.parked = tuple(
                p for p in state.parked
                if str(p.get("opid", "")) != key)
        coverage.capabilities_assessed += (str(
            action.get("capability_id", "")),)
        coverage.observations += (observation.observation_id,)
        cost = max(0, int(observation.request_cost))
        coverage.requests_spent += cost
        state.budgets["campaign_requests_spent"] = int(
            state.budgets.get("campaign_requests_spent", 0) or 0) + cost
        network = int((observation.detail or {}).get(
            "network_requests_made", 0) or 0)
        if network:
            # Browser network traffic is bounded separately from the
            # Phase 31 operation budget; the campaign reports the real
            # number without double-charging the one approved operation.
            state.budgets["browser_network_spent"] = int(
                state.budgets.get("browser_network_spent", 0) or 0) + network
        previous_outcome = coverage.last_outcome
        coverage.last_outcome = observation.kind
        if cost:
            now = float(self._clock())
            state.last_request_at = {**state.last_request_at, asset: now}
            # The global rate window's evidence: every actual request is
            # recorded, pruned to what can still matter (the window).
            window = float((state.plan.get("budget") or {}).get(
                "window_seconds", 60.0) or 60.0)
            times = tuple(float(t) for t in (state.request_times or ())
                          if now - float(t) < window)
            state.request_times = (times + (now,))[-1024:]
        # Only an actual request debits the contract's ceiling: an offline
        # (class 1) action issues no request, and a target-facing step
        # that was refused before the wire (a no-wire inconclusive, zero
        # requests) must not consume the capability's own budget either.
        capability_key = self._capability_key(
            asset, str(action.get("capability_id", "")))
        if cost:
            state.capability_requests = {
                **state.capability_requests,
                capability_key: int((state.capability_requests or {}).get(
                    capability_key, 0) or 0) + int(cost)}

        self._refresh_multi_class(state)

        if coverage.state == CoverageState.CONFIRMED_FINDING.value and \
                observation.kind != "confirmed_finding":
            # Confirmation is monotonic.  Later unrelated observations are
            # still retained and budgeted above, but they do not erase a real
            # independently reproduced finding or its last_outcome.
            coverage.last_outcome = previous_outcome
            state.events = self._record(state, ({
                "event": "confirmation_preserved",
                "asset": asset,
                "observation": observation.observation_id},))
            # Preserving confirmation is not a reason to skip the new
            # observation's completion and correlation lifecycle.
            state.events = self._record(state, ({
                "event": "action_completed", "asset": asset,
                "capability_id": observation.capability_id,
                "kind": observation.kind,
                "observation": observation.observation_id},))
            self.bots.exploit_done(
                "authorized operation completed on %s: %s"
                % (asset, observation.kind),
                asset=asset, capability_id=observation.capability_id,
                kind=observation.kind,
                observation_id=observation.observation_id,
                request_cost=observation.request_cost)
            state.chains = self._analyze_chains(state)
            return state

        kind = observation.kind
        if kind == "confirmed_finding":
            coverage.state = CoverageState.CONFIRMED_FINDING.value
            coverage.findings += (observation.observation_id,)
            coverage.note = ("an executed step's own classification "
                             "confirmed this finding; the scheduler "
                             "recorded it and upgraded nothing itself")
            state.events = self._record(state, ({"event": "finding_confirmed", "asset": asset,
                              "observation": observation.observation_id},))
            from agent.campaign_planner import mode_policy
            if mode_policy(state.mode).stop_after_first_confirmed_finding:
                state.events = self._record(state, ({"event": "mode_stop",
                                  "mode": state.mode,
                                  "reason": "discovery mode stops at the "
                                            "first confirmed finding"},))
                return self._finish(
                    state, CampaignStatus.COMPLETED,
                    "discovery mode: the first confirmed finding stopped "
                    "the campaign; further assets were not assessed")
        elif kind == "finding_candidate":
            coverage.state = CoverageState.CANDIDATE_REQUIRES_EVIDENCE.value
        else:
            # A hypothesis, a plain observation, and a negative or
            # inconclusive result all leave the asset partial until its
            # planned actions run out -- at which point ``_next_action``
            # closes it.  A negative result is preserved as evidence of what
            # was attempted and observed; it proves nothing about the
            # absence of a vulnerability.
            coverage.state = CoverageState.PARTIALLY_ASSESSED.value
            if kind in ("negative", "inconclusive"):
                coverage.note = (
                    "the action recorded a %s result: what was attempted "
                    "and observed is preserved as evidence; this is not "
                    "proof that no vulnerability exists" % kind)
            if kind == "hypothesis":
                state.hypotheses += ({
                    "hypothesis_id": observation.observation_id,
                    "asset": asset,
                    "capability_id": observation.capability_id,
                    "statement": observation.statement,
                    "provenance": observation.provenance,
                    "confidence": observation.confidence,
                    "depends_on": list((observation.detail or {}).get(
                        "depends_on") or ()),
                    "supported": bool((observation.detail or {}).get(
                        "supported", False))},)
        state.events = self._record(state, ({"event": "action_completed", "asset": asset,
                          "capability_id": observation.capability_id,
                          "kind": kind,
                          "observation": observation.observation_id},))
        self.bots.exploit_done(
            "authorized operation completed on %s: %s"
            % (asset, kind),
            asset=asset, capability_id=observation.capability_id,
            kind=kind, observation_id=observation.observation_id,
            request_cost=observation.request_cost)

        should_chain = kind in ("hypothesis", "confirmed_finding",
                                "finding_candidate")
        if not should_chain and state.mode in ("chain_discovery",
                                               "comprehensive"):
            should_chain = len(state.observations) % 4 == 0
        if should_chain:
            state.chains = self._analyze_chains(state)
        return state

    def _raise_budget_authorization(self, state: SchedulerState, asset: str,
                                    action: Mapping[str, Any],
                                    reason: str) -> Optional[str]:
        """Ask the operator for the campaign's explicit budget raise.

        Returns the request id, or None when one is already pending (the
        operator is asked exactly once, and re-asking would flood the
        inbox).  The campaign then parks in ``awaiting_input`` and resumes
        from its checkpoint on the answer -- per-operation approvals do not
        silently raise the campaign budget, so this is the only honest way
        forward when the policy-derived limit is spent.
        """
        if any(r.get("question_kind") == "budget_authorization"
               and r.get("status") == "pending"
               for r in state.input_requests):
            return None
        budgets = state.budgets or {}
        spent = int(budgets.get("campaign_requests_spent", 0) or 0)
        limit = int(budgets.get("campaign_request_limit", 0) or 0)
        # The per-asset limit is part of the SAME budget, so the question names
        # it.  Asking only for the campaign total left an operator's honest,
        # complete answer unable to unblock the campaign: the asset itself was
        # spent, the campaign total had room, and the campaign then asked again
        # -- and again -- for a number that could not help.  Both numbers are
        # named now, so one answer really is one answer.
        asset_limit = int(budgets.get("per_asset_limit", 0) or 0)
        asset_spent = 0
        for coverage in state.coverage:
            if coverage.asset == str(asset or ""):
                asset_spent = int(coverage.requests_spent or 0)
                break
        per_asset_note = (
            " and 'per_asset_requests' to raise the per-asset limit for "
            "%s (%d of %d spent)" % (asset, asset_spent, asset_limit)
        ) if asset_limit else ""
        question = ("the campaign budget is spent (%d of %d requests%s); "
                    "enter the TOTAL number of requests to authorize for "
                    "this campaign"
                    % (spent, limit, per_asset_note))
        reason = ("per-operation approvals do not silently override the "
                  "campaign budget; a raise requires the operator's "
                  "explicit authorization and stays within the program's "
                  "policy")
        request_id = self.collaborators.raise_input(
            asset="", action={}, question=question, reason=reason,
            metadata={"purpose": "budget_authorization",
                      "spent": spent, "limit": limit,
                      "blocked_asset": str(asset or ""),
                      "blocked_capability": str(
                          action.get("capability_id", "") if action else "")})
        state.input_requests += (
            {"request_id": request_id, "asset": "",
             "question_kind": "budget_authorization",
             "status": "pending",
             "question": question, "reason": reason},)
        state.parked += (
            {"opid": "opid-budget-auth", "asset": "",
             "capability_id": "",
             "waiting_on": request_id,
             "kind": "input",
             "purpose": "budget_authorization"},)
        state.events = self._record(state, ({"event": "budget_authorization_requested",
                          "spent": spent, "limit": limit,
                          "asset": str(asset or ""),
                          "reason": str(reason or "")[:200]},))
        return request_id

    def _record_failure(self, state: SchedulerState, asset: str,
                        action: Mapping[str, Any], failure_class: FailureClass,
                        reason: str) -> SchedulerState:
        key = self._operation_key(state, asset, action)
        # A BUDGET-refused operation is not an attempted operation: it
        # never reached the transport, and the blocker (the budget) is one
        # the operator can lift.  Recording its identity as attempted
        # made the refusal permanent -- the live Reddit campaign's
        # reflection marker was refused on the per-asset budget, marked
        # attempted, and never re-armed after the operator authorized more,
        # so a derived, justified, approved observation was silently
        # stranded with the campaign reporting complete.
        already_attempted = key in state.attempts
        if not already_attempted and failure_class is not                 FailureClass.BUDGET_EXHAUSTED:
            state.attempts += (key,)
        coverage = next((c for c in state.coverage
                         if c.asset == asset), None)
        if coverage is not None:
            if failure_class is FailureClass.SCOPE_OR_POLICY_BLOCKED:
                coverage.state = CoverageState.BLOCKED_SCOPE_POLICY.value
            elif failure_class is FailureClass.BUDGET_EXHAUSTED:
                coverage.state = CoverageState.DEFERRED_BUDGET.value
            else:
                coverage.state = CoverageState.FAILED_OPERATIONALLY.value
            coverage.failure_class = failure_class.value
            coverage.note = reason
        state.events = self._record(state, ({"event": "action_failed", "asset": asset,
                          "failure_class": failure_class.value,
                          "reason": reason},))
        # The repair bot's path: detect → diagnose → prescribe →
        # validate, recorded in the journal the Orchestration view reads.
        # The outcome validator reads the coverage record this failure
        # just wrote: the durable proof of where the fault stands.
        def _fault_outcome() -> str:
            cov = next((c for c in state.coverage if c.asset == asset),
                       None)
            if cov is None:
                return "no coverage record"
            return "coverage=%s" % cov.state

        self.bots.repair(
            failure_class=str(failure_class.value), reason=reason,
            asset=asset,
            capability_id=str(action.get("capability_id", "")),
            outcome_validator=_fault_outcome)
        if failure_class is FailureClass.BUDGET_EXHAUSTED:
            # Ask before terminalising.  The approved-operation path in
            # ``_resume_parked`` already raises the operator's explicit
            # budget authorization, but the GATE path reached here instead
            # when an approved operation's request would exceed the
            # limit -- and a terminal ``budget_exhausted`` then ended the
            # campaign with no way forward and no request on record.  The
            # live Netlify campaign stopped exactly there: 8 of 8 spent,
            # terminal, zero pending input requests, while the operator
            # had authorized more.  Per-operation approvals do not
            # silently raise the campaign budget, so the raise is asked
            # for and the campaign stays resumable.
            self._raise_budget_authorization(state, asset, action, reason)
            return self._settle(state)
        if failure_class is FailureClass.CANCELLED:
            return self._finish(state, CampaignStatus.STOPPED, reason)
        return self._settle(state)

    # -- resuming parked actions -------------------------------------------------

    def _resume_parked(self, state: SchedulerState
                       ) -> Optional[SchedulerState]:
        """Resume the operations parked on an answered input or approval.

        Each parked operation resumes on its own record: an answered input
        fills the research values and moves the operation to its approval
        boundary; a recorded approval runs it through the injected
        execution collaborator.  Independent operations -- including other
        distinct operations of the same asset -- are untouched here and
        continue on later iterations.
        """
        for record in tuple(state.parked):
            if self._is_stopped():
                return self._finish(state, CampaignStatus.STOPPED,
                                    "the global stop was raised")
            opid = str(record.get("opid", ""))
            kind = str(record.get("kind", ""))
            asset = str(record.get("asset", ""))
            waiting_on = str(record.get("waiting_on", ""))
            asset_plan = self._asset_plan(state, asset)
            action = self._action_by_identity(state, asset_plan, asset,
                                              opid)
            if action is None and kind == "approval":
                # Re-bind by (asset, capability): an approval park whose
                # opid was lost (a state repair, a migration) still names
                # its asset and capability, and the recorded approval is
                # bound to the fingerprint.  Dropping it would orphan an
                # approved operation.
                candidates = [dict(candidate) for candidate in
                              (asset_plan or {}).get("actions") or ()
                              if operation_fingerprint(asset, candidate) ==
                              waiting_on]
                if len(candidates) == 1:
                    action = candidates[0]
                    record["opid"] = self._operation_key(
                        state, asset, action)
                    opid = str(record["opid"])
                else:
                    state.events = self._record(state, ({
                        "event": "approval_identity_mismatch",
                        "asset": asset, "fingerprint": waiting_on,
                        "reason": "no unique plan action matches the approved fingerprint",
                    },))
                    continue
            if action is None:
                # The plan no longer carries this operation: its park
                # record is closed rather than left dangling.
                state.parked = tuple(p for p in state.parked
                                     if str(p.get("opid", "")) != opid)
                continue
            if kind == "input":
                request = next(
                    (r for r in state.input_requests
                     if r.get("request_id") == waiting_on), None)
                if request is None or request.get("status") != "answered":
                    continue
                if str(request.get("question_kind", "")) == \
                        "policy_research_handle":
                    # A policy-handle answer does not change the operation:
                    # the recorded approval still binds, so the operation
                    # resumes straight to its approved execution.
                    fingerprint = str(request.get("fingerprint", ""))
                    approval = next(
                        (a for a in state.approvals
                         if a.get("fingerprint") == fingerprint
                         and a.get("status") == "approved"), None)
                    action = self._action_by_identity(
                        state, asset_plan, asset, opid)
                    if approval is None or action is None:
                        continue
                    # Do not execute from the input-answer branch.  Convert the
                    # park into the ordinary approval continuation so campaign
                    # budget, rate and fresh-issuance checks all run again.
                    for parked in state.parked:
                        if str(parked.get("opid", "")) == opid:
                            parked["kind"] = "approval"
                            parked["waiting_on"] = fingerprint
                    state.events = self._record(state, ({
                        "event": "policy_handle_approval_continuation",
                        "asset": asset, "fingerprint": fingerprint},))
                    return state
                supplied = dict(request.get("supplied_answers") or {})
                action = dict(action)
                action["resolved_inputs"] = {**dict(
                    action.get("resolved_inputs") or {}), **supplied}
                action["inputs_needed"] = []
                action["execution_class"] = "class_3_target_facing_execution"
                self._clear_park(state, opid)
                state.events = self._record(state, ({"event": "action_resumed",
                                  "asset": asset,
                                  "resumed_from": "answered_input"},))
                return self._prepare_and_approve(state, asset, action,
                                                 self._coverage(state, asset))
            if kind == "approval":
                approval = next(
                    (a for a in state.approvals
                     if a.get("fingerprint") == waiting_on), None)
                if approval is None or approval.get("status") != "approved":
                    continue
                if operation_fingerprint(asset, action) != waiting_on:
                    state.events = self._record(state, ({
                        "event": "approval_identity_mismatch",
                        "asset": asset, "fingerprint": waiting_on,
                        "reason": "the resumed action does not match the approved operation",
                    },))
                    continue
                # The prepared root may have been lost across a process
                # boundary (the prepare ran in another process): re-run the
                # offline preparation and refresh the durable approval
                # record, so the issuance seam can find the prepared
                # campaign.  Preparation issues no request and creates no
                # authority; a base collaborator's no-root detail never
                # overwrites a real one.
                if not dict(approval.get("operation") or {}).get("root"):
                    prepared = self.collaborators.prepare(
                        asset, action, {"campaign_id": state.campaign_id})
                    if prepared.ok and "root" in dict(prepared.detail):
                        refreshed = dict(approval)
                        refreshed["operation"] = dict(prepared.detail)
                        state.approvals = tuple(
                            a if a.get("fingerprint") != waiting_on
                            else refreshed for a in state.approvals)
                # Budget enforcement: the campaign's allocation binds
                # EVERY execution path, including operator-approved ones.
                # An individual approval authorizes the operation's
                # scope and method; it does not silently raise the
                # campaign's budget.  When the budget would be exceeded,
                # the operation parks as deferred and the operator is
                # asked for an explicit budget authorization.
                budget = state.budgets
                limit = int(budget.get("campaign_request_limit", 0) or 0)
                spent = int(budget.get("campaign_requests_spent", 0) or 0)
                operation_cost = max(1, int(
                    action.get("expected_cost_requests", 1) or 1))
                if limit and spent + operation_cost > limit:
                    budget_key = "%s|%s" % (asset,
                                            action.get("capability_id", ""))
                    state.rate_deferred = {
                        **state.rate_deferred,
                        budget_key: float(self._clock()) + 3600.0}
                    coverage = self._coverage(state, asset)
                    if coverage is not None:
                        coverage.state = CoverageState.DEFERRED_BUDGET.value
                        coverage.failure_class = FailureClass.BUDGET_EXHAUSTED
                        coverage.note = (
                            "the campaign budget is exhausted (%d of %d "
                            "requests); the approved operation needs the "
                            "operator's explicit budget authorization to "
                            "proceed" % (spent, limit))
                    state.events = self._record(state, ({"event": "budget_exhausted_approved",
                                      "asset": asset,
                                      "spent": spent, "limit": limit},))
                    # The operator is asked exactly once: without the
                    # request the campaign would sit blocked with no way
                    # to proceed -- per-operation approvals do not
                    # silently raise the campaign budget, and the raise
                    # is the operator's explicit decision.
                    if not any(
                        r.get("question_kind") == "budget_authorization"
                        and r.get("status") == "pending"
                        for r in state.input_requests):
                        question = (
                            "the campaign budget is exhausted (%d of %d "
                            "requests spent) with approved operations "
                            "waiting; enter the TOTAL number of requests to "
                            "authorize for this campaign" % (spent, limit))
                        reason = ("per-operation approvals do not silently "
                                  "override the campaign budget; a budget "
                                  "increase requires the operator's explicit "
                                  "authorization and stays within program "
                                  "policy")
                        request_id = self.collaborators.raise_input(
                            asset="", action={},
                            question=question, reason=reason,
                            metadata={"purpose": "budget_authorization",
                                      "spent": spent, "limit": limit})
                        state.input_requests += (
                            {"request_id": request_id, "asset": "",
                             "question_kind": "budget_authorization",
                             "status": "pending",
                             "question": question,
                             "reason": reason},)
                        state.parked += (
                            {"opid": "opid-budget-auth",
                             "asset": "", "capability_id": "",
                             "waiting_on": request_id,
                             "kind": "input",
                             "purpose": "budget_authorization"},)
                        self.bots.repair(
                            failure_class="budget_exhausted",
                            reason="the campaign budget is exhausted with "
                                   "approved operations waiting",
                            asset="", capability_id="",
                            outcome_validator=lambda:
                                "input request %s pending" % request_id)
                    return self._settle(state)
                allowed, retry_after = self._rate_allows(state, asset)
                if not allowed:
                    # The operator's approval stands; the transport window
                    # does not yet permit the request.
                    key = "%s|%s" % (asset, action.get("capability_id", ""))
                    previous_deadline = float(
                        state.rate_deferred.get(key, 0.0) or 0.0)
                    # The park record, not a permanent asset/capability key,
                    # identifies THIS operation's deferral.  A later operation
                    # (or an expired retry) gets a fresh deadline and one
                    # journal cycle; polling an unexpired retry stays quiet.
                    new_deferral = (not record.get("retry_after")
                                    or previous_deadline <= self._clock())
                    if new_deferral:
                        state.rate_deferred = {
                            **state.rate_deferred,
                            key: float(self._clock()) + float(retry_after)}
                        self._pending_rate_deferrals.append({
                            "key": key, "asset": asset,
                            "capability_id": str(action.get(
                                "capability_id", "")),
                            "fingerprint": waiting_on,
                            "retry_after": float(retry_after)})
                    record["retry_after"] = round(float(retry_after), 3)
                    coverage = self._coverage(state, asset)
                    if coverage is not None:
                        coverage.state = CoverageState.DEFERRED_BUDGET.value
                        coverage.failure_class = FailureClass.TRANSIENT.value
                        coverage.note = (
                            "the approved operation is rate limited: retry "
                            "after %.1f second(s); the recorded approval "
                            "stands and the operation resumes from its "
                            "checkpoint" % float(retry_after))
                    state.events = self._record(state, ({"event": "rate_limited_approved",
                                      "asset": asset,
                                      "fingerprint": waiting_on,
                                      "retry_after": round(retry_after, 3)},))
                    return self._settle(state)
                # Automatic issuance-on-derivation: the approved operation
                # is about to execute, so its envelope is issued (or
                # refreshed) NOW rather than discovered expired at the
                # transport.  A live envelope stands untouched; an expired
                # one is re-issued from the operator's recorded references
                # through the full existing issuance authority, so the
                # campaign's own cadence -- rate windows, model-assisted
                # chain analyses, other assets' work -- can never outlive
                # the approval the operator already gave.  A re-preparation
                # onto a fresh root (root drift) is resolved through the
                # SAME root the execution will use, so the refresh cannot
                # land somewhere unused.
                issuance = self.collaborators.ensure_fresh_issuance(
                    asset, action,
                    {"campaign_id": state.campaign_id,
                     "approved_operation": approval.get("operation"),
                     "fingerprint": waiting_on})
                if isinstance(issuance, Mapping) and \
                        issuance.get("refreshed"):
                    state.events = self._record(state, ({"event": "issuance_refreshed",
                                      "asset": asset,
                                      "fingerprint": waiting_on,
                                      "source": str(issuance.get(
                                          "source", "")),
                                      "new_expiration_epoch": int(
                                          issuance.get(
                                              "new_expiration_epoch",
                                              0) or 0)},))
                    self.bots.repair(
                        failure_class="authorization_invalid_or_stale",
                        reason=("the approved operation's envelope expired "
                                "before execution; re-issued from the "
                                "operator's recorded references before "
                                "the request ran"),
                        asset=asset,
                        capability_id=str(action.get("capability_id", "")),
                        outcome_validator=lambda:
                            "issuance refreshed for %s on %s"
                            % (str(action.get("capability_id", "")), asset))
                try:
                    budget = state.budgets
                    campaign_remaining = max(0, int(budget.get(
                        "campaign_request_limit", 0) or 0) - int(
                            budget.get("campaign_requests_spent", 0) or 0))
                    cover = next(
                        (c for c in state.coverage if c.asset == asset), None)
                    asset_remaining = max(0, int(budget.get(
                        "per_asset_limit", 0) or 0) - int(
                            getattr(cover, "requests_spent", 0) or 0)) \
                        if int(budget.get("per_asset_limit", 0) or 0) else 80
                    step = self.collaborators.execute_target_facing(
                        asset, action,
                        {"campaign_id": state.campaign_id,
                         "credential_reference":
                             self._principal_reference_of(state, action),
                         "approved_operation": approval.get("operation"),
                         "fingerprint": waiting_on,
                         "campaign_remaining": campaign_remaining,
                         "asset_remaining": asset_remaining})
                except AuthorizationMissing as missing:
                    # Approved but not yet authorized: the approval stays
                    # recorded and the campaign parks with the reason.  The
                    # operator's issuance (the two out-of-band references)
                    # is what moves it forward.
                    coverage = self._coverage(state, asset)
                    if coverage is not None:
                        coverage.state = CoverageState.WAITING_APPROVAL.value
                        coverage.note = str(missing)
                    # Recorded ONCE per parked operation, not once per
                    # pass: the supervisor resumes the campaign many times
                    # and the same refusal would otherwise flood the event
                    # log with thousands of identical entries.
                    already = any(
                        str(e.get("fingerprint", "")) == waiting_on
                        and e.get("event") ==
                        "execution_awaiting_authorization"
                        for e in state.events)
                    if not already:
                        state.events = self._record(state, ({"event":
                                          "execution_awaiting_authorization",
                                          "asset": asset,
                                          "fingerprint": waiting_on,
                                          "detail": str(missing)},))
                    # The module's own contract: "an action waiting for
                    # input or approval never blocks independent offline
                    # work on other assets."  RETURNING here starved the
                    # whole campaign -- one operation parked on an
                    # issuance the operator has not yet supplied (a root
                    # with no recorded references) made every later
                    # iteration re-park the same operation and never
                    # reach the other assets' work.  Continuing to the
                    # next parked record lets the loop proceed; the park
                    # record and the recorded approval both survive.
                    continue
                except OperatorInputRequired as required:
                    # The operation is approved but genuinely needs a value
                    # only the operator has: park it for input, keep the
                    # recorded approval bound to its fingerprint, and let
                    # the operator's answer resume the same operation.
                    request_id = self.collaborators.raise_input(
                        asset=asset, action=action,
                        question=str(required.question),
                        reason=str(required.reason),
                        metadata={"purpose": "policy_research_handle",
                                  "fingerprint": waiting_on,
                                  **required.metadata})
                    self._clear_park(state, opid)
                    state.parked += ({"opid": opid, "asset": asset,
                                      "capability_id": str(
                                          action.get("capability_id", "")),
                                      "waiting_on": request_id,
                                      "kind": "input",
                                      "fingerprint": waiting_on,
                                      "purpose": "policy_research_handle"},)
                    state.input_requests += (
                        {"request_id": request_id, "asset": asset,
                         "capability_id": str(
                             action.get("capability_id", "")),
                         "question_kind": "policy_research_handle",
                         "status": "pending",
                         "fingerprint": waiting_on},)
                    state.events = self._record(state, ({"event": "input_requested",
                                      "asset": asset,
                                      "request_id": request_id,
                                      "purpose": "policy_research_handle"},))
                    return self._settle(state)
                observation = Observation(
                    observation_id=self._observation_id(
                        state, asset, action),
                    asset=asset,
                    capability_id=str(action.get("capability_id", "")),
                    kind=str(step.kind), statement=str(step.statement),
                    provenance=str(step.provenance or
                                   "operator-approved execution"),
                    confidence=str(step.confidence),
                    request_cost=int(step.request_cost),
                    detail={"execution_class":
                            "class_3_target_facing_execution",
                            **dict(step.detail)})
                state.events = self._record(state, ({"event": "action_resumed",
                                  "asset": asset,
                                  "resumed_from": "recorded_approval"},))
                return self._absorb(state, asset, action,
                                    self._coverage(state, asset), observation)
        return None

    def _clear_park(self, state: SchedulerState, opid: str) -> None:
        state.parked = tuple(p for p in state.parked
                             if str(p.get("opid", "")) != opid)

    def _coverage(self, state: SchedulerState,
                  asset: str) -> Optional[AssetCoverage]:
        return next((c for c in state.coverage if c.asset == asset), None)

    def _action_by_identity(self, state: SchedulerState,
                            asset_plan: Optional[Mapping[str, Any]],
                            asset: str,
                            opid: str) -> Optional[Dict[str, Any]]:
        """The plan action whose operation identity this is."""
        if asset_plan is None:
            return None
        for action in asset_plan.get("actions") or ():
            if self._operation_key(state, asset, action) == opid:
                return dict(action)
        return None

    def _parked_action(self, state: SchedulerState, coverage: AssetCoverage,
                       asset_plan: Optional[Mapping[str, Any]]
                       ) -> Optional[Dict[str, Any]]:
        """The action a parked asset is waiting on (the first unassessed)."""
        if asset_plan is None:
            return None
        assessed = set(coverage.capabilities_assessed)
        for action in asset_plan.get("actions") or ():
            if str(action.get("capability_id", "")) not in assessed:
                return dict(action)
        return None

    # -- campaign-wide chain analysis --------------------------------------------

    def _knowledge_records(self, state: SchedulerState
                           ) -> List[Any]:
        """The accumulated knowledge the generator reads.

        Observations carry their own semantic detail; hypotheses carry
        their declared dependencies and whether they are supported.  The
        semantic family comes from the capability contract, never from the
        statement's wording.
        """
        from agent.chain_discovery import KnowledgeRecord, semantic_family

        records: List[Any] = []
        for observation in state.observations:
            detail = dict(observation.detail or {})
            records.append(KnowledgeRecord(
                record_id=observation.observation_id,
                asset=observation.asset,
                capability_id=observation.capability_id,
                kind=observation.kind,
                statement=observation.statement,
                provenance=observation.provenance,
                confidence=observation.confidence,
                depends_on=tuple(detail.get("depends_on") or ()),
                supported=bool(detail.get("supported", False)),
                semantic_family=semantic_family(observation.capability_id),
                preconditions=tuple(detail.get("preconditions") or ()),
                data_object=str(detail.get("data_object", "")),
                # The record carries its own request detail -- above all
                # the authorization the observation ran under.  Omitting
                # it made every record anonymous, so the distinct-
                # principal rule could never see a differential: the
                # campaign recorded the authority and the chain layer
                # never received it.
                detail={**detail, "request_cost": int(
                    observation.request_cost or 0)}))
        return records

    def _candidate_findings_for(self, state: SchedulerState,
                                 chains: Any) -> Tuple[Dict[str, Any], ...]:
        """The candidate findings the demonstrated chains in this pass support.

        Reads only what the pass just derived plus the campaign's retained
        authorizations, and yields nothing at all unless a chain is FULLY
        demonstrated -- a candidate from an undemonstrated chain would report
        a suspicion as a lead.
        """
        from agent.candidate_finding import (
            derive_candidate_finding, reconcile_candidate_findings)
        authorizations = []
        for approval in state.approvals:
            if approval.get("status") != "approved":
                continue
            approved = dict(approval)
            if not str(approved.get("auth_id", "") or "").strip():
                # Production approval records name fingerprint/asset/
                # capability/operation, not auth_id.  The durable issuance
                # for that operation's root is the authoritative binding;
                # _root_auth_id reads exactly its issued_context.json.
                operation = approved.get("operation") or {}
                auth_id = _root_auth_id(Path(str(operation.get("root", ""))))
                if auth_id:
                    approved["auth_id"] = auth_id
            authorizations.append(approved)
        out: List[Dict[str, Any]] = []
        current_ids: set = set()
        known = {str(f.get("finding_id", ""))
                 for f in state.candidate_findings}
        for chain in chains or ():
            finding = derive_candidate_finding(
                chain=dict(chain),
                observations=[dict(self._observation_snapshot(o))
                              for o in state.observations],
                authorizations=authorizations,
                campaign_id=str(state.campaign_id or ""),
                program_id=str(state.program_id or ""))
            if finding is None:
                continue
            current_ids.add(str(finding["finding_id"]))
            if finding["finding_id"] in known:
                continue
            known.add(finding["finding_id"])
            out.append(finding)
            if out:
                # ``exploit_result`` does not exist on SchedulerBots -- the
                # first pass that ever derived a candidate crashed right
                # here, after the finding was made but before it could be
                # reported.  The exploit stage's completed-result record is
                # ``exploit_done``.
                self.bots.exploit_done(
                    "candidate finding derived: %s"
                    % finding["claim"][:160],
                    finding_id=str(finding["finding_id"]),
                    chain_id=str(chain.get("chain_id", "")),
                    outcome="candidate recorded")
        # A tightened derivation must reconcile durable state: only current
        # candidates and independently evaluated history remain.  Appending
        # alone left two 404-backed candidates alive after the rule changed.
        state.candidate_findings = reconcile_candidate_findings(
            state.candidate_findings, current_ids)
        return tuple(out)

    # -- independent reproduction -------------------------------------------

    def _original_references_for(self, state: SchedulerState
                                 ) -> Dict[str, List[str]]:
        """Nonsecret references the original operations already consumed."""
        references: Dict[str, set] = {
            "approval_reference": set(),
            "authorization_reference": set(),
            "final_approval_reference": set(),
        }
        for approval in state.approvals:
            operation = approval.get("operation") or {}
            root = Path(str(operation.get("root", "")))
            try:
                issued = json.loads((root / "issued_context.json")
                                    .read_text(encoding="utf-8"))
            except (OSError, ValueError):
                issued = {}
            for field, key in (
                    ("approval_reference_supplied", "approval_reference"),
                    ("authorization_reference_supplied",
                     "authorization_reference")):
                value = str(issued.get(field, "") or "")
                if value:
                    references[key].add(value)
            try:
                final = json.loads(
                    (root / "operator_execution_approval.json")
                    .read_text(encoding="utf-8"))
                value = str(final.get("approval_reference", "") or "")
                if value:
                    references["final_approval_reference"].add(value)
            except (OSError, ValueError):
                pass
        return {name: sorted(values)
                for name, values in references.items()}

    def _original_reference_snapshot(
            self, state: SchedulerState, candidate: Mapping[str, Any]
            ) -> Tuple[Dict[str, List[str]], bool]:
        """References plus proof every cited original operation has all three.

        Missing files are not an empty reference set.  Each authorization the
        candidate cites must map to an original issued_context with approval and
        authorization references and an operator_execution_approval with a final
        approval reference.  Otherwise independence is unprovable and blocked.
        """
        references = self._original_references_for(state)
        required = {str(a) for a in candidate.get("authorizations_used") or ()
                    if str(a)}
        complete = bool(required)
        found = set()
        for approval in state.approvals:
            if approval.get("status") != "approved":
                continue
            operation = approval.get("operation") or {}
            root = Path(str(operation.get("root", "")))
            try:
                issued = json.loads((root / "issued_context.json")
                                    .read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            auth_id = str(issued.get("auth_id", "") or "")
            if auth_id not in required:
                continue
            found.add(auth_id)
            if not str(issued.get("approval_reference_supplied", "") or ""):
                complete = False
            if not str(issued.get("authorization_reference_supplied", "")
                       or ""):
                complete = False
            try:
                final = json.loads(
                    (root / "operator_execution_approval.json")
                    .read_text(encoding="utf-8"))
                if not str(final.get("approval_reference", "") or ""):
                    complete = False
            except (OSError, ValueError):
                complete = False
        if found != required:
            complete = False
        return references, complete

    def _ensure_verification_requests(self, state: SchedulerState) -> None:
        """Create operator intent for candidates that have no such intent.

        This is an inert durable record: no root, envelope, approval or target
        request is created.  The existing candidate list remains authoritative;
        repeated analysis passes do not duplicate the request.
        """
        from agent.independent_reproduction import (
            verification_request_for_candidate)

        known = {str(r.get("finding_id", ""))
                 for r in state.verification_requests}
        for candidate in state.candidate_findings:
            finding_id = str(candidate.get("finding_id", ""))
            if not finding_id or finding_id in known:
                continue
            if str(candidate.get("status", "candidate")) != "candidate":
                continue
            # Legacy candidates may predate comparator validation.  Without a
            # deterministic comparator there is no independent verdict to
            # approve, so do not create operator intent that can only BLOCK.
            if str((candidate.get("comparison") or {}).get(
                    "type", "") or "") != "principal_differential_v1":
                continue
            references, complete = self._original_reference_snapshot(
                state, candidate)
            request = verification_request_for_candidate(
                campaign_id=state.campaign_id, candidate=candidate,
                original_references=references,
                original_reference_provenance_complete=complete)
            state.verification_requests += (request,)
            known.add(finding_id)
            state.events = self._record(state, ({
                "event": "verification_requested",
                "finding_id": finding_id,
                "verification_request_id":
                    request["verification_request_id"],
                "status": "pending_operator"},))

    def start_verification(self, state: SchedulerState, finding_id: str,
                           *, approval_reference: str,
                           authorization_reference: str,
                           final_approval_reference: str) -> Dict[str, Any]:
        """Record operator approval for a real second pass, WITHOUT running it.

        The supervisor's next bounded iteration advances the request through
        the actual driver.  GUI approval therefore creates intent only, never a
        second execution engine in the request handler.
        """
        finding_id = str(finding_id)
        attempts = sorted(
            (dict(r) for r in state.verification_requests
             if str(r.get("finding_id", "")) == finding_id),
            key=lambda r: (int(r.get("attempt", 1) or 1),
                           str(r.get("verification_request_id", ""))))
        if not attempts:
            raise ValueError("no verification request exists for this finding")
        request = attempts[-1]
        request_candidate = dict(request.get("candidate") or {})
        if str((request_candidate.get("comparison") or {}).get(
                "type", "") or "") != "principal_differential_v1":
            raise ValueError("the request snapshot has no deterministic "
                             "comparator; independent reproduction is not "
                             "applicable")
        if not all(str(v or "").strip() for v in (
                approval_reference, authorization_reference,
                final_approval_reference)):
            raise ValueError("all three operator references are required")
        from agent.campaign_preparation import _operator_reference
        approval_reference = _operator_reference(
            approval_reference, "the second-pass approval reference")
        authorization_reference = _operator_reference(
            authorization_reference, "the second-pass authorization reference")
        final_approval_reference = _operator_reference(
            final_approval_reference, "the second-pass final approval reference")
        if request.get("original_reference_provenance_complete") is False:
            raise ValueError("original reference provenance is incomplete; "
                             "independent reproduction is not authorized")
        if request.get("status") == "finished":
            latest_outcome = next(
                (dict(o) for o in state.verification_outcomes
                 if str(o.get("outcome_id", "")) ==
                 str(request.get("latest_outcome_id", ""))), None)
            if latest_outcome and latest_outcome.get("status") == "SUPPORTED":
                raise ValueError("a supported finding cannot be retried")
            # An explicit approval after BLOCKED/INCONCLUSIVE/REFUTED starts a
            # NEW numbered attempt.  Every previous verification reference is
            # now part of the independence snapshot, so a retry cannot replay
            # an earlier context or silently replace its history.
            from agent.independent_reproduction import (
                verification_request_for_candidate)
            references, complete = self._original_reference_snapshot(
                state, dict(request.get("candidate") or {}))
            for previous in attempts:
                for name in references:
                    value = str(previous.get(name, "") or "")
                    if value and value not in references[name]:
                        references[name].append(value)
            request = verification_request_for_candidate(
                campaign_id=state.campaign_id,
                candidate=dict(request.get("candidate") or {}),
                original_references=references,
                attempt=int(request.get("attempt", 1) or 1) + 1,
                original_reference_provenance_complete=complete)
            state.verification_requests += (request,)
        elif request.get("status") != "pending_operator":
            raise ValueError("this verification request is not pending")
        request["status"] = "approved"
        request["approval_reference"] = str(approval_reference).strip()
        request["authorization_reference"] = str(
            authorization_reference).strip()
        request["final_approval_reference"] = str(
            final_approval_reference).strip()
        request["approved_utc"] = _utc_now()
        state.verification_requests = tuple(
            request if str(r.get("verification_request_id", "")) ==
            str(request["verification_request_id"]) else r
            for r in state.verification_requests)
        state.events = self._record(state, ({
            "event": "verification_approved",
            "finding_id": finding_id,
            "verification_request_id":
                request["verification_request_id"]},))
        self._persist(state)
        return request

    @staticmethod
    def _outcome_record_bound(outcome: Mapping[str, Any],
                              request: Mapping[str, Any]) -> bool:
        """Validate schema/status and deterministic outcome identity."""
        from agent.independent_reproduction import (
            OUTCOME_SCHEMA, OUTCOMES, _outcome as rebuild_outcome)
        if outcome.get("schema_version") != OUTCOME_SCHEMA:
            return False
        status = str(outcome.get("status", ""))
        if status not in OUTCOMES:
            return False
        try:
            requests = int(outcome.get("requests_executed", 0) or 0)
        except (TypeError, ValueError):
            return False
        if requests < 0:
            return False
        expected = rebuild_outcome(
            request, status,
            reason=str(outcome.get("reason", "")),
            steps=list(outcome.get("steps") or ()),
            current_epoch=int(outcome.get("created_epoch", 0) or 0),
            requests_executed=requests)
        return str(expected.get("outcome_id", "")) == str(
            outcome.get("outcome_id", ""))

    def _outcome_for_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        """Latest durable outcome for one request, used after interruption."""
        root = self.data_dir / "independent_reproduction"
        if not root.is_dir():
            return None
        matches = []
        for path in root.glob("*.json"):
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            from agent.independent_reproduction import OUTCOME_SCHEMA, OUTCOMES
            if str(record.get("schema_version", "")) != OUTCOME_SCHEMA or \
                    str(record.get("status", "")) not in OUTCOMES:
                continue
            if str(record.get("verification_request_id", "")) == request_id:
                matches.append(record)
        matches.sort(key=lambda r: (int(r.get("created_epoch", 0) or 0),
                                    str(r.get("outcome_id", ""))))
        return matches[-1] if matches else None

    def _interrupted_verification_outcome(self, request: Mapping[str, Any]
                                          ) -> Dict[str, Any]:
        """Account for an interrupted attempt from its per-step durable roots."""
        from agent.independent_reproduction import _outcome, BLOCKED
        from agent.response_observation import load_response_observations
        proven = 0
        unknown = 0
        request_id = str(request.get("verification_request_id", ""))
        for prepared_path in (self.data_dir / "campaign_studio").glob(
                "*/prepared_campaign.json"):
            try:
                prepared = json.loads(prepared_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if str(prepared.get("operation_identity", "")) != request_id:
                continue
            root = prepared_path.parent
            events = _verified_ledger_events(root)
            executing = [event for event in events
                         if str(event.get("kind", "")) == "executing"]
            returned = max([int((event.get("detail") or {}).get(
                "requests_made", 0) or 0) for event in events
                if str(event.get("kind", "")) == "phase31_runner_returned"]
                or [0])
            responses = load_response_observations(root)
            if returned > 0 or responses:
                proven += max(1, returned)
            elif executing:
                unknown += 1
        outcome = _outcome(
            request, BLOCKED,
            reason=("the reproduction attempt was interrupted after %d proven "
                    "request(s); %d additional transport attempt(s) are "
                    "uncertain. Operator review is required before retry."
                    % (proven, unknown)),
            steps=(), current_epoch=int(self._clock()), requests_executed=proven)
        outcome["operator_review_required"] = True
        outcome["interrupted_transport_unknown"] = unknown > 0
        return outcome

    def _advance_verification(
            self, state: SchedulerState,
            verification_request_id: Optional[str] = None) -> SchedulerState:
        """Advance at most one exact real reproduction attempt per iteration."""
        from agent.independent_reproduction import (
            _blocked, execute_and_persist_candidate_reproduction,
            persist_outcome)

        if verification_request_id is not None:
            request = next((dict(r) for r in state.verification_requests
                            if str(r.get("verification_request_id", "")) ==
                            str(verification_request_id)), None)
            if request is None:
                raise ValueError("verification task names no such request")
            if str(request.get("campaign_id", "")) != state.campaign_id or \
                    str(request.get("finding_id", "")) not in {
                        str(f.get("finding_id", ""))
                        for f in state.candidate_findings}:
                raise ValueError("verification task campaign/finding binding "
                                 "does not match the campaign")
        else:
            request = next((dict(r) for r in state.verification_requests
                            if r.get("status") == "running"), None)
            if request is None:
                request = next((dict(r) for r in state.verification_requests
                                if r.get("status") == "approved"), None)
            if request is None:
                return state

        request_id = str(request["verification_request_id"])
        # A completed durable outcome is merged before any recovery/execution,
        # so a taken-but-interrupted task never causes a second target request.
        outcome = self._outcome_for_request(request_id)
        if outcome is not None:
            return self._merge_verification_outcome(state, outcome)
        if request.get("status") == "running":
            outcome = self._interrupted_verification_outcome(request)
            persist_outcome(self.data_dir, outcome)
            return self._merge_verification_outcome(state, outcome)
        if request.get("status") != "approved":
            return state

        request["status"] = "running"
        request["started_epoch"] = int(self._clock())
        state.verification_requests = tuple(
            request if str(r.get("verification_request_id", "")) ==
            request_id else r for r in state.verification_requests)
        self._persist(state)
        from agent.autonomous_launch import (
            handle_for_program, read_program, read_scope_evidence)
        program, _path = read_program(self.data_dir, state.program_id)
        # The scope cache is keyed by the program's HackerOne handle.  Without
        # passing it, a valid cached authority record is missed and this path
        # can fall through to an unintended control-plane fetch.
        evidence = read_scope_evidence(
            self.data_dir, program, handle=handle_for_program(program))
        outcome = execute_and_persist_candidate_reproduction(
            request=request, data_dir=self.data_dir, program=program,
            scope_evidence=evidence,
            approval_reference=request["approval_reference"],
            authorization_reference=request["authorization_reference"],
            final_approval_reference=request["final_approval_reference"],
            current_epoch=int(self._clock()),
            credential_store_dir=getattr(self, "credential_store_dir", None),
            guardian_verdict_observer=lambda verdict, **context:
                self.bots.guardian_verdict(verdict, **context))
        return self._merge_verification_outcome(state, outcome)

    def _real_outcome_is_admissible(self, outcome: Mapping[str, Any],
                                    request: Mapping[str, Any]) -> bool:
        """Cross-check every supported/refuted step against durable evidence.

        An outcome JSON is only a claim.  It cannot become confirmation unless
        its root, issuance, final approval, one-request ledger and retained
        response observation agree, and the comparator recomputes to the same
        verdict.  Fabricated, stale, shared-authority or malformed records fail
        closed before any state transition.
        """
        from agent.independent_reproduction import (
            OUTCOME_SCHEMA, _compare as recompute_outcome)
        from agent.response_observation import load_response_observations

        status = str(outcome.get("status", ""))
        if not self._outcome_record_bound(outcome, request):
            return False
        if status not in ("SUPPORTED", "REFUTED"):
            requests = int(outcome.get("requests_executed", 0) or 0)
            if requests == 0:
                return status in ("BLOCKED", "INCONCLUSIVE")
            recovered = self._interrupted_verification_outcome(request)
            return (status in ("BLOCKED", "INCONCLUSIVE")
                    and int(recovered.get("requests_executed", 0) or 0) == requests)
        if outcome.get("schema_version") != OUTCOME_SCHEMA:
            return False
        steps = list(outcome.get("steps") or ())
        if len(steps) < 2 or not outcome.get("independent_execution"):
            return False
        if int(outcome.get("requests_executed", 0) or 0) != sum(
                int(step.get("requests_made", 0) or 0) for step in steps):
            return False
        if any(int(step.get("requests_made", 0) or 0) != 1 for step in steps):
            return False
        roots = {str(step.get("root", "")) for step in steps}
        if len(roots) != len(steps):
            return False
        auth_ids = {str(step.get("auth_id", "") or "") for step in steps}
        if "" in auth_ids or len(auth_ids) != len(steps):
            return False
        original = {str(a) for a in outcome.get(
            "original_authorization_ids") or ()}
        if auth_ids & original:
            return False
        recorded_ids = {str(a) for a in outcome.get(
            "reproduction_authorization_ids") or ()}
        if recorded_ids != auth_ids:
            return False
        from agent.independent_reproduction import _steps_for
        recipe_steps = _steps_for(dict(request.get("candidate") or {}))
        if len(recipe_steps) != len(steps):
            return False
        second_references = [str(request.get(name, "") or "")
                             for name in ("approval_reference",
                                          "authorization_reference",
                                          "final_approval_reference")]
        if any(not value for value in second_references) or \
                len(set(second_references)) != 3:
            return False
        original_union = {
            str(value) for values in (request.get(
                "original_references") or {}).values()
            for value in (values or ())}
        if original_union & set(second_references):
            return False
        if str(outcome.get("finding_id", "")) != str(request.get("finding_id", "")):
            return False
        for index, step in enumerate(steps):
            expected = recipe_steps[index]
            root = Path(str(step.get("root", "")))
            try:
                prepared = json.loads((root / "prepared_campaign.json")
                                      .read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return False
            if str(prepared.get("operation_identity", "")) != \
                    str(request.get("verification_request_id", "")):
                return False
            if str(prepared.get("capability_id", "")) != str(
                    expected.get("capability_id", "")) or \
                    str(prepared.get("target_url", "")) != str(
                        expected.get("target_url", "")) or \
                    str(prepared.get("hostname", "")) != str(
                        expected.get("asset", "")):
                return False
            if dict(prepared.get("target_inputs") or {}) != dict(
                    expected.get("target_inputs") or {}):
                return False
            expected_reference = str(expected.get("credential_reference", "") or "")
            if str(step.get("credential_reference", "") or "") != \
                    expected_reference:
                return False
            if str((prepared.get("dossier", {}).get("capability", {}) or {})
                   .get("credential_reference", "") or "") != expected_reference:
                return False
            try:
                issued = json.loads((root / "issued_context.json")
                                    .read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return False
            auth_id = str(step.get("auth_id", ""))
            if str(issued.get("auth_id", "")) != auth_id:
                return False
            if str(issued.get("target_url", "")) != str(
                    step.get("target_url", "")):
                return False
            if str(issued.get("capability_id", "")) != str(
                    step.get("capability_id", "")):
                return False
            if str(issued.get("approval_reference_supplied", "")) != \
                    second_references[0] or \
                    str(issued.get("authorization_reference_supplied", "")) != \
                    second_references[1]:
                return False
            if not (root / "operator_execution_approval.json").is_file():
                return False
            try:
                approval = json.loads(
                    (root / "operator_execution_approval.json")
                    .read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return False
            # Consumption changes the live envelope fingerprint by design, so
            # execution_approval_valid is false AFTER a real request.  Recovery
            # must verify the approval against the issued context's recorded
            # pre-execution binding instead of recomputing the changed envelope.
            if str(approval.get("approval_reference", "")) != \
                    second_references[2] or \
                    str(approval.get("binding_fingerprint", "")) != str(
                        issued.get("binding_fingerprint", "")):
                return False
            executing = sum(
                1 for event in _verified_ledger_events(root)
                if str(event.get("kind", "")) == "executing"
                and str((event.get("detail") or {}).get(
                    "target_url", "")) == str(step.get("target_url", ""))
                and str((event.get("detail") or {}).get(
                    "method", "GET")) == str(step.get("method", "GET")))
            if executing != 1:
                return False
            response = step.get("response") or {}
            candidates = [record for record in load_response_observations(root)
                          if str(record.get("target_url", "")) ==
                          str(step.get("target_url", ""))
                          and str(record.get("authorization_id", "")) ==
                          auth_id]
            if len(candidates) != 1:
                return False
            record = candidates[0]
            comparisons = {
                "observation_digest": str(record.get("observation_digest", "")),
                "body_digest": str(record.get("body_digest", "")),
                "normalized_body_digest": str(
                    record.get("normalized_body_digest", "")),
                "body_length": int(record.get("body_length", 0) or 0),
                "status_code": int(record.get("status_code", 0) or 0),
            }
            if comparisons != {
                    "observation_digest": str(response.get(
                        "observation_digest", "")),
                    "body_digest": str(response.get("body_digest", "")),
                    "normalized_body_digest": str(
                        response.get("normalized_body_digest", "")),
                    "body_length": int(response.get("body_length", 0) or 0),
                    "status_code": int(response.get("status_code", 0) or 0)}:
                return False
            if not comparisons["observation_digest"] or not \
                    comparisons["body_digest"] or not \
                    comparisons["normalized_body_digest"]:
                return False
        # Recompute with the request's candidate snapshot, not the outcome's
        # claimed status.  The request is supplied by _merge, not ambient state.
        recomputed = recompute_outcome(
            dict(request.get("candidate") or {}), request, steps,
            int(outcome.get("created_epoch", 0) or 0),
            int(outcome.get("requests_executed", 0) or 0))
        return str(recomputed.get("status", "")) == status

    def _merge_verification_outcome(
            self, state: SchedulerState, outcome: Mapping[str, Any]
            ) -> SchedulerState:
        """Idempotently merge one real outcome into the original campaign."""
        outcome = dict(outcome)
        outcome_id = str(outcome.get("outcome_id", ""))
        if any(str(o.get("outcome_id", "")) == outcome_id
               for o in state.verification_outcomes):
            return state
        request_id = str(outcome.get("verification_request_id", ""))
        request = next((dict(r) for r in state.verification_requests
                        if str(r.get("verification_request_id", "")) ==
                        request_id), None)
        if request is None:
            raise ValueError("verification outcome has no matching request")
        if str(outcome.get("recipe_digest", "")) != str(
                request.get("recipe_digest", "")) or str(
                outcome.get("campaign_id", "")) != state.campaign_id or str(
                outcome.get("program_id", "")) != state.program_id:
            raise ValueError("verification outcome binding does not match")
        if not self._real_outcome_is_admissible(outcome, request):
            raise ValueError("supported/refuted outcome lacks real "
                             "independent execution evidence")

        state.budgets["verification_requests_spent"] = int(
            state.budgets.get("verification_requests_spent", 0) or 0) + int(
                outcome.get("requests_executed", 0) or 0)
        state.verification_outcomes += (outcome,)
        status = str(outcome.get("status", ""))
        state.verification_requests = tuple(
            {**r, "status": "finished",
             "latest_outcome_id": outcome_id}
            if str(r.get("verification_request_id", "")) == request_id else r
            for r in state.verification_requests)
        finding_id = str(request.get("finding_id", ""))
        candidates = []
        for existing in state.candidate_findings:
            candidate = dict(existing)
            if str(candidate.get("finding_id", "")) == finding_id:
                previous = str(candidate.get("status", "candidate"))
                candidate["latest_verification_outcome_id"] = outcome_id
                if outcome.get("operator_review_required"):
                    candidate["verification_review_required"] = True
                if previous in ("confirmed", "refuted") and previous != \
                        status.lower():
                    # Terminal outcomes never flap silently.  Preserve the
                    # original status and require operator review of conflict.
                    candidate["verification_review_required"] = True
                elif status == "SUPPORTED":
                    candidate["status"] = "confirmed"
                    candidate["independently_validated"] = True
                    candidate["verified_by"] = [{
                        "outcome_id": outcome_id,
                        "authorization_ids": list(
                            outcome.get("reproduction_authorization_ids") or []),
                    }]
                elif status == "REFUTED":
                    candidate["status"] = "refuted"
                    candidate["independently_validated"] = True
                    candidate["verified_by"] = [{
                        "outcome_id": outcome_id,
                        "authorization_ids": list(
                            outcome.get("reproduction_authorization_ids") or []),
                    }]
                else:
                    candidate["independently_validated"] = False
            candidates.append(candidate)
        state.candidate_findings = tuple(candidates)
        state.events = self._record(state, ({
            "event": "verification_outcome",
            "finding_id": finding_id,
            "outcome_id": outcome_id,
            "status": status,
            "requests_executed": int(outcome.get("requests_executed", 0) or 0),
        },))
        if status == "SUPPORTED":
            candidate = next((dict(f) for f in state.candidate_findings
                              if str(f.get("finding_id", "")) == finding_id),
                             None)
            if candidate is not None and candidate.get("status") == \
                    "confirmed" and not candidate.get(
                        "verification_review_required"):
                self._record_independent_confirmation(state, request, outcome)
        self._persist(state)
        return state

    def _record_independent_confirmation(
            self, state: SchedulerState, request: Mapping[str, Any],
            outcome: Mapping[str, Any]) -> None:
        """Write one confirmation observation for a supported real attempt."""
        outcome_id = str(outcome["outcome_id"])
        finding_id = str(request.get("finding_id", ""))
        if any(o.kind == "confirmed_finding"
               and str(o.detail.get("finding_id", "")) == finding_id
               for o in state.observations):
            return
        if any(str(o.detail.get("verification_outcome_id", "")) == outcome_id
               for o in state.observations):
            return
        candidate = dict(request.get("candidate") or {})
        evidence = list(candidate.get("evidence") or ())
        asset = str((evidence[0] if evidence else {}).get("asset", ""))
        capability = str((candidate.get("comparison") or {})
                         .get("capability_id", ""))
        observation = Observation(
            observation_id="confirmed-" + outcome_id,
            asset=asset, capability_id=capability,
            kind="confirmed_finding",
            statement=("the candidate's normalized differential was "
                       "independently reproduced under a distinct approved "
                       "authorization context"),
            provenance="independent reproduction through the real gated driver",
            confidence="observed", request_cost=0,
            detail={"verification_outcome_id": outcome_id,
                    "finding_id": str(request.get("finding_id", "")),
                    "reproduction_authorization_ids": list(
                        outcome.get("reproduction_authorization_ids") or []),
                    "note": ("independently reproduced observation, not a "
                             "bounty-grade vulnerability verdict")})
        state.observations += (observation,)
        for coverage in state.coverage:
            if coverage.asset != asset:
                continue
            coverage.observations += (observation.observation_id,)
            coverage.findings += (observation.observation_id,)
            coverage.last_outcome = "confirmed_finding"
            coverage.state = CoverageState.CONFIRMED_FINDING.value
            coverage.note = ("a real independent reproduction supported the "
                             "candidate's normalized observation")
        state.events = self._record(state, ({
            "event": "finding_confirmed", "asset": asset,
            "observation": observation.observation_id,
            "verification_outcome_id": outcome_id},))

    @staticmethod
    def _observation_snapshot(observation: Any) -> Dict[str, Any]:
        """Adapt one scheduler observation to the candidate input schema.

        Scheduler observations keep execution metadata under ``detail``;
        candidate_finding intentionally accepts flat, body-free records.
        Normalize the retained response facts instead of handing it a shape
        whose authorization, target, digest, and recipe fields are empty.
        Raw detail/body previews are not propagated into this snapshot.
        """
        data = observation.to_dict() if hasattr(observation, "to_dict") \
            else dict(observation)
        detail = data.pop("detail", {}) or {}
        if not isinstance(detail, Mapping):
            detail = {}
        response = detail.get("response_observation") or {}
        if hasattr(response, "to_dict"):
            response = response.to_dict()
        if not isinstance(response, Mapping):
            response = {}

        def _text(*values: Any) -> str:
            for value in values:
                if value is None:
                    continue
                text = str(value).strip()
                if text:
                    return text
            return ""

        authorization_id = _text(
            data.get("authorization_id"), detail.get("authorization_id"),
            detail.get("auth_id"), response.get("authorization_id"))
        data["authorization_id"] = authorization_id
        data["target_url"] = _text(
            data.get("target_url"), detail.get("target_url"),
            response.get("target_url"), detail.get("target"))
        data["method"] = _text(data.get("method"), detail.get("method")) \
            or "GET"
        data["credential_reference"] = _text(
            data.get("credential_reference"),
            detail.get("credential_reference"))
        provenance = detail.get("application_provenance")
        if isinstance(provenance, Mapping) and provenance:
            data["application_provenance"] = dict(provenance)
        data["response_status"] = _text(
            data.get("response_status"), detail.get("response_status"),
            response.get("status_code"), detail.get("status_code"),
            detail.get("http_status"))
        data["body_digest"] = _text(
            data.get("body_digest"), detail.get("body_digest"),
            response.get("body_digest"))
        data["normalized_body_digest"] = _text(
            data.get("normalized_body_digest"),
            detail.get("normalized_body_digest"),
            response.get("normalized_body_digest"))
        raw_inputs = (data.get("target_inputs")
                      or detail.get("resolved_inputs")
                      or detail.get("target_inputs") or {})
        safe_inputs: Dict[str, str] = {}
        if isinstance(raw_inputs, Mapping):
            import re as _re
            for key, value in raw_inputs.items():
                name = str(key)
                # Principal references are opaque and validated downstream.
                # Other secret-shaped fields are omitted: if the recipe then
                # lacks a required input, reproduction must block, not guess.
                if name != "second_principal_reference" and _re.search(
                        r"(?i)(?:token|secret|password|cookie|session|"
                        r"api[_-]?key|authorization)", name):
                    continue
                safe_inputs[name] = str(value)[:512]
        # Preparation needs the asset hostname before it can rebuild the
        # exact approved URL.  Planner actions usually carry it; recover it
        # from the observation itself when the action record omitted it.
        safe_inputs.setdefault("hostname", str(data.get("asset", "") or ""))
        data["target_inputs"] = safe_inputs
        length = data.get("body_length", detail.get(
            "body_length", response.get("body_length", 0)))
        try:
            data["body_length"] = int(length or 0)
        except (TypeError, ValueError):
            data["body_length"] = 0
        return data

    def _composed_chains(self, state: SchedulerState, edges: Any,
                         validations: Any, records: Any) -> List[Dict[str, Any]]:
        """Compose the discovered graph into candidate chains.

        Asset-started paths need at least two hops; a single relationship
        between two actual observations is the deliberate differential
        exception.  Zero cost: this reads only the edges, validations and
        knowledge records the pass just derived.  A transition is
        ``demonstrated`` only when retained, cost-bearing evidence backs it;
        a one-hop chain requires that evidence on BOTH endpoints.  Everything
        else stays a hypothesis with a named missing link.

        A refusal here degrades the recording, never the pass: the campaign's
        chain analysis already recorded its one-hop records before this ran.
        """
        from agent.chain_composer import compose_chains
        if not edges:
            return []
        semantic_by_record: Dict[str, str] = {}
        asset_by_record: Dict[str, str] = {}
        capability_by_record: Dict[str, str] = {}
        for record in records or ():
            record_id = str(getattr(record, "record_id", ""))
            if not record_id:
                continue
            asset_by_record[record_id] = str(getattr(record, "asset", ""))
            capability_by_record[record_id] = str(
                getattr(record, "capability_id", ""))
            # The semantic is what the capability's own CONTRACT establishes,
            # not a guess about the response: the chain title then reads
            # "authorization_context -> object_identifier" instead of a
            # capability id, which is what makes a chain readable to an
            # operator.  A contract that establishes nothing is left unnamed
            # rather than labelled with a guess.
            semantic = ""
            contract = CAPABILITY_INDEX.get(
                getattr(record, "capability_id", ""))
            if contract is not None:
                establishes = list(getattr(contract, "establishes", ()) or ())
                if establishes:
                    semantic = str(establishes[0])
            if semantic:
                semantic_by_record[record_id] = semantic
        # Kind and demonstration are separate facts.  The observation-kind
        # set controls the one-hop composition exception; the stricter
        # retained, cost-bearing subset controls demonstrated status.
        observed = {
            str(o.observation_id) for o in state.observations
            if str(o.kind) == "observation"}
        demonstrated = {
            str(o.observation_id) for o in state.observations
            if str(o.kind) == "observation"
            and int(o.request_cost or 0) > 0}
        try:
            return compose_chains(
                # The edges and validations are the typed dataclasses the
                # generator and the validator returned; ``dict(edge)`` on a
                # dataclass raises TypeError (it is not iterable), which
                # silently emptied every composition pass on the live
                # campaign (journal: "chain composition refused: TypeError
                # ('CandidateEdge' object is not iterable)").  Serialize the
                # way the state store does, with each record's own to_dict.
                edges=[e.to_dict() for e in edges],
                validations=[v.to_dict() for v in validations],
                semantic_by_record=semantic_by_record,
                asset_by_record=asset_by_record,
                demonstrated_records=demonstrated,
                observation_records=observed,
                # The records here are observations/hypotheses, not asset
                # nodes.  Do not let a hypothesis inherit an asset start or
                # source-evidence exemption merely by belonging to an asset.
                asset_records=set(),
                capability_id_by_record=capability_by_record,
                program_id=str(state.program_id or ""),
                campaign_id=str(state.campaign_id or ""))
        except Exception as exc:  # noqa: BLE001 - never break the pass
            self.bots.guardian(
                "chain composition refused: %s (%s)"
                % (type(exc).__name__, exc),
                blocker="chain composition")
            return []

    def _analyze_chains(self, state: SchedulerState) -> Tuple[
            Mapping[str, Any], ...]:
        """Build candidate chains over the campaign's accumulated evidence.

        The typed graph and its permitted edges come from the existing
        ``agent.vuln_chain`` engine: a relationship outside the edge table
        is refused, not invented.  The scheduler's contribution is the
        campaign-wide node set -- every asset and every hypothesis this
        campaign accumulated, across assets -- plus the declared
        dependencies between hypotheses, so a candidate chain can span
        assets and findings while a chain with a missing prerequisite is
        reported as a missing link rather than built.
        """
        from agent.vuln_chain import (ChainGraph, ChainTransition, EdgeType,
                                      Node, NodeType, build_candidate_chain,
                                      deduplicate, make_node_id)

        self._refresh_multi_class(state)
        # Candidate intent is inert and idempotent.  It is created before any
        # new analysis so an existing candidate also reaches the operator's
        # verification queue; nothing here authorizes or executes a request.
        self._ensure_verification_requests(state)
        graph = ChainGraph(campaign_id=state.campaign_id)
        asset_nodes: Dict[str, str] = {}
        for coverage in state.coverage:
            node_id = make_node_id(state.campaign_id, "asset", coverage.asset)
            if graph.node(node_id) is None:
                graph.add_node(Node(
                    node_id=node_id, node_type=NodeType.ASSET.value,
                    label=coverage.asset,
                    provenance="the campaign plan's eligible-asset "
                               "enumeration",
                    confidence="observed"))
            asset_nodes[coverage.asset] = node_id

        by_id: Dict[str, Dict[str, Any]] = {}
        for hypothesis in state.hypotheses:
            hypothesis_id = str(hypothesis.get("hypothesis_id", ""))
            if not hypothesis_id:
                continue
            asset = str(hypothesis.get("asset", ""))
            asset_node = asset_nodes.get(asset)
            if asset_node is None:
                continue
            hypothesis_node = make_node_id(state.campaign_id, "hyp",
                                           hypothesis_id)
            if graph.node(hypothesis_node) is None:
                graph.add_node(Node(
                    node_id=hypothesis_node,
                    node_type=NodeType.HYPOTHESIS.value,
                    label=str(hypothesis.get("statement", ""))[:120],
                    provenance=str(hypothesis.get("provenance",
                                                  "capability contract")),
                    confidence=str(hypothesis.get("confidence",
                                                  "hypothesis")),
                    evidence_refs=(hypothesis_id,)))
            by_id[hypothesis_id] = {"node": hypothesis_node,
                                    "asset": asset,
                                    "asset_node": asset_node,
                                    "hypothesis": hypothesis}

        chains: List[Dict[str, Any]] = []
        for hypothesis_id, entry in sorted(by_id.items()):
            hypothesis = entry["hypothesis"]
            transitions = [ChainTransition(
                source=entry["asset_node"], target=entry["node"],
                edge_type=EdgeType.REACHES.value,
                precondition="the request is approved and authorized",
                evidence_refs=(hypothesis_id,),
                demonstrated=False)]
            title = "the authorized asset reaches the hypothesis"
            for dependency in hypothesis.get("depends_on") or ():
                dependency_id = str(dependency)
                target = by_id.get(dependency_id)
                if target is None:
                    # A declared dependency with no accumulated hypothesis
                    # is a missing prerequisite, not a link.
                    continue
                supported = bool(target["hypothesis"].get("supported"))
                transitions.append(ChainTransition(
                    source=entry["node"], target=target["node"],
                    edge_type=EdgeType.DEPENDS_ON.value,
                    precondition=("the dependency is independently "
                                  "supported by an executed observation"),
                    evidence_refs=(dependency_id,),
                    demonstrated=supported))
                title = "a cross-asset dependency chain"
            chain = build_candidate_chain(
                graph=graph,
                chain_id="chain-%s" % hypothesis_id,
                title=title,
                transitions=transitions,
                impact="the observable semantic the capability establishes",
                conditions=["the operator approves the exact operation",
                            "the envelope authorizes the single request"],
                contradictions=(), scope_blockers=(),
                approval_required=True)
            chains.append(chain.to_dict())
        # The discovery layer: candidate relationships the campaign has
        # not explicitly declared, each validated deterministically, each
        # recorded with its own status.
        records = self._knowledge_records(state)
        if records:
            from agent.chain_discovery import (
                generate_candidate_edges, propose_follow_ups,
                suggest_candidate_edges, validate_candidate_edge)

            unified = str(state.plan.get(
                "research_protocol", "")) == "multi-class-v1"
            correlation_stats: Dict[str, Any] = {}
            edges = generate_candidate_edges(
                records,
                eligible_assets=[str(a.get("asset", ""))
                                 for a in state.plan.get("assets") or ()],
                known_dependencies={str(h.get("hypothesis_id", "")):
                                    tuple(h.get("depends_on") or ())
                                    for h in state.hypotheses},
                max_edges=4096 if unified else None,
                stats=correlation_stats)
            if unified:
                state.research_state["stage_b"] = {
                    **dict(state.research_state.get("stage_b") or {}),
                    "correlation_bounds": correlation_stats,
                }
            # Model assist: the local model may SUGGEST additional
            # relationships from the campaign's own evidence statements.
            # Every suggestion passes the same deterministic validation
            # and carries its model provenance; a suggestion is never
            # executed or promoted without the operator's approval of an
            # exact operation.  Any failure yields nothing and the
            # deterministic path stands.
            #
            # A durable cooldown bounds how often the campaign may call
            # the model: a local 3B model needs ~75s for a full JSON
            # reply, and the chain analysis runs inside the operator's
            # approve/resume request path -- without the cooldown one
            # approval could block the GUI for minutes.  The cooldown is
            # persisted, so it survives restarts and process boundaries.
            if self.model_provider is not None and \
                    bool(state.plan.get("model_assist")):
                import time as _time
                now_epoch = _time.time()
                last_model_at = float(state.budgets.get(
                    "last_model_suggestion_epoch", 0) or 0)
                if now_epoch - last_model_at >= _MODEL_SUGGESTION_COOLDOWN:
                    state.budgets["last_model_suggestion_epoch"] = \
                        now_epoch
                    suggested, note = suggest_candidate_edges(
                        records, self.model_provider,
                        eligible_assets=[str(a.get("asset", ""))
                                         for a in state.plan.get("assets")
                                         or ()])
                    if suggested:
                        edges = edges + suggested
                        state.events = self._record(state, ({"event": "model_edges_suggested",
                                          "accepted": len(suggested),
                                          "note": note},))
                    elif note:
                        state.events = self._record(state, ({"event": "model_edges_unavailable",
                                          "note": note},))
            validations = [validate_candidate_edge(
                edge, records,
                eligible_assets=[str(a.get("asset", ""))
                                 for a in state.plan.get("assets") or ()])
                for edge in edges]
            state.candidate_edges = tuple(edge.to_dict() for edge in edges)
            state.edge_validations = tuple(validation.to_dict()
                                           for validation in validations)
            # Multi-hop chains: PATHS through the graph this pass just built,
            # so the campaign reasons about a SEQUENCE of relationships rather
            # than one edge at a time.  The per-hypothesis records above stay
            # (each names what reaches one semantic); this composes them, and
            # a chain's impact is the establishing capability contract's own
            # property -- never an invented one.
            composed = self._composed_chains(state, edges, validations, records)
            if composed:
                # These chains belong in the SAME return value as the
                # per-hypothesis and supported-edge chains below.  Mutating
                # state.chains here only wrote a transient: all production
                # callers replace state.chains with this function's return,
                # so the composed chains disappeared at the assignment.
                # Extending the local list makes them durable through the
                # real call path, including the final report.
                chains.extend(composed)
                # A demonstrated chain is the strongest thing the campaign's
                # own evidence supports.  It becomes a CANDIDATE FINDING: the
                # observation it made, the evidence behind it, and the exact
                # recipe an independent party re-runs.  It never becomes a
                # verified vulnerability here -- that needs a separate pass.
                # The helper returns only NEW findings (it filters ids already
                # present), so APPEND them.  Replacing the tuple erased every
                # existing candidate on the second identical analysis pass.
                derived_findings = self._candidate_findings_for(
                    state, composed)
                state.candidate_findings = (
                    tuple(state.candidate_findings) + derived_findings)
                # The first call happens before this pass builds its graph;
                # call again AFTER appending new candidates or a final analysis
                # pass can leave a new finding with no Start control.
                self._ensure_verification_requests(state)
            self.bots.recon_done(
                "chain analysis rebuilt: %d candidate relationship(s), "
                "%d chain(s)" % (len(edges), len(chains)),
                candidate_edges=len(edges), chains=len(chains))
            per_action = int(state.budgets.get("per_action_limit", 1) or 1)
            # The pairs this campaign already executed: an offline
            # capability that ran for an asset produced that asset's
            # recorded hypothesis, so proposing a re-run would duplicate
            # work the campaign already did.
            executed_pairs = [
                (c.asset, capability)
                for c in state.coverage
                for capability in c.capabilities_assessed]
            proposals, unresolved = propose_follow_ups(
                edges, validations, records, per_action_requests=per_action,
                executed_pairs=executed_pairs)
            state.follow_up_proposals = tuple(
                proposal.to_dict() for proposal in proposals)
            state.unresolved_transitions = tuple(unresolved)
            # A supported edge becomes a supported transition in a chain;
            # a hypothetical one stays a hypothesis with its missing links.
            for edge, validation in zip(edges, validations):
                if validation.status != "supported":
                    continue
                target = next((r for r in records
                               if r.record_id == edge.target_id), None)
                source = next((r for r in records
                               if r.record_id == edge.source_id), None)
                if target is None or source is None:
                    continue
                chain = build_candidate_chain(
                    graph=graph,
                    chain_id="chain-%s" % edge.edge_id,
                    title=("a %s relationship discovered from the "
                           "campaign's evidence"
                           % edge.relationship),
                    transitions=(ChainTransition(
                        source=make_node_id(state.campaign_id, "rec",
                                            source.record_id),
                        target=make_node_id(state.campaign_id, "rec",
                                            target.record_id),
                        edge_type=edge.relationship,
                        precondition="; ".join(edge.preconditions)
                        or "the campaign's own evidence",
                        evidence_refs=edge.supporting_observations,
                        demonstrated=True),),
                    impact="the relationship between the two records",
                    conditions=["the campaign's accumulated evidence"],
                )
                chains.append(chain.to_dict())

        deduplicated = deduplicate(_chains_from_dicts(chains))
        result = tuple(c.to_dict() for c in deduplicated)
        if str(state.plan.get("research_protocol", "")) == "multi-class-v1":
            stage_b = dict(state.research_state.get("stage_b") or {})
            current = str(stage_b.get("current_input_fingerprint", ""))
            if stage_b.get("last_completed_fingerprint") != current:
                stage_b["correlation_runs"] = int(
                    stage_b.get("correlation_runs", 0) or 0) + 1
            stage_b["last_completed_fingerprint"] = current
            stage_b["observation_count"] = len(state.observations)
            stage_b["chain_count"] = len(result)
            stage_b["candidate_count"] = len(state.candidate_findings)
            final = (state.research_state.get("stage_a", {}) or {}).get(
                "status") in ("quiescent", "awaiting_operator")
            stage_b["final"] = bool(final)
            stage_b["status"] = "complete" if final else "incremental"
            state.research_state["stage_b"] = stage_b
        return result

    # -- the final report ---------------------------------------------------------

    def _compare_captured_observations(self, state: SchedulerState
                                        ) -> SchedulerState:
        """Compare captured response observations sharing a differential
        signature.

        Zero requests: the comparison derives its facts from evidence
        the campaign already acquired and retained, so it runs before
        the request-budget gate.  A DELTA is recorded with its
        per-field evidence as a differential result -- never a claimed
        finding.
        """
        # The differential pass: captured response observations that
        # share a differential signature on the same asset are compared
        # deterministically.  A DELTA is the strongest derived follow-up
        # the campaign can justify on its own evidence -- the responses
        # to different inputs differed in a derived fact -- and it
        # becomes a recorded differential result, never a claimed
        # finding.  The comparison is re-run on every derivation so a
        # later observation that closes the differential is reflected
        # immediately.
        from agent.response_observation import (
            compare_response_observations, group_by_endpoint,
            load_response_observations)
        differential_assets = {}
        collected: List[Dict[str, Any]] = []
        for approval in state.approvals:
            if approval.get("status") != "approved":
                continue
            root = str((approval.get("operation") or {}).get("root",
                                                              "") or "")
            if not root:
                continue
            asset = str(approval.get("asset", ""))
            for record in load_response_observations(Path(root)):
                collected.append(record)
                signature = str(record.get("differential_signature",
                                           ""))
                if not signature:
                    continue
                key = (asset, str(approval.get("capability_id", "")),
                       signature)
                differential_assets.setdefault(key, []).append(record)
        deltas = 0
        # One comparison per PAIR, shared by both grouping paths: the
        # signature path and the endpoint path can see the same two
        # observations, and a pair that shares more than one query key
        # lands in several endpoint groups.  Counting per comparison would
        # multiply one delta into several.
        seen_pairs = set()

        def _pair_key(first: Mapping[str, Any],
                      second: Mapping[str, Any]) -> tuple:
            return (str(first.get("observation_digest", "")),
                    str(second.get("observation_digest", "")))

        unified = str(state.plan.get(
            "research_protocol", "")) == "multi-class-v1"

        def _store_comparison(*, asset: str, capability_id: str,
                              signature: str, baseline: Mapping[str, Any],
                              probe: Mapping[str, Any],
                              comparison: Mapping[str, Any]) -> None:
            verdict = str(comparison.get("verdict", "INDETERMINATE"))
            if not unified and verdict != "DELTA":
                return
            record = {
                "asset": asset, "capability_id": capability_id,
                "differential_signature": signature,
                "baseline": dict(baseline), "probe": dict(probe),
                "comparison": dict(comparison), "verdict": verdict,
                "kind": "value_differential",
            }
            for index, existing in enumerate(state.differential_results):
                if str(existing.get("baseline", {}).get(
                        "observation_digest", "")) != str(
                            baseline.get("observation_digest", "")) or \
                        str(existing.get("probe", {}).get(
                            "observation_digest", "")) != str(
                                probe.get("observation_digest", "")):
                    continue
                if str(existing.get("verdict", "")) != verdict or \
                        dict(existing.get("comparison") or {}) != dict(comparison):
                    state.differential_results = (
                        state.differential_results[:index] + (record,)
                        + state.differential_results[index + 1:])
                    state.events = self._record(state, ({
                        "event": "differential_verdict_updated",
                        "asset": asset, "verdict": verdict},))
                return
            state.differential_results = state.differential_results + (record,)
            state.events = self._record(state, ({
                "event": "differential_same" if verdict == "SAME"
                else "differential_delta",
                "asset": asset, "capability_id": capability_id,
                "signature": signature,
                "field_deltas": comparison.get("field_deltas")},))

        for (asset, capability_id, signature), records in sorted(
                differential_assets.items()):
            if len(records) < 2:
                continue
            baseline = records[0]
            for probe in records[1:]:
                pair_key = _pair_key(baseline, probe)
                if pair_key in seen_pairs:
                    continue
                comparison = compare_response_observations(baseline,
                                                          probe)
                if not unified and comparison.get("verdict") != "DELTA":
                    continue
                seen_pairs.add(pair_key)
                deltas += 1
                _store_comparison(
                    asset=asset, capability_id=capability_id,
                    signature=signature, baseline=baseline, probe=probe,
                    comparison=comparison)
        # The second differential path, which the signature grouping cannot
        # see: two observations of the SAME asset on the SAME canonical
        # target under the SAME query key, differing only in the VALUES.
        # That is the definition of a differential -- the responses to
        # different inputs -- and it is what every behavioural follow-up
        # produces, so grouping by capability alone left every one of them
        # incomparable (the live Insightly campaign held a 302 baseline and
        # its follow-up and recorded zero differential results).
        #
        # The binding class stays in the signature and keeps its own
        # grouping: it prevents comparing capabilities that measure
        # DIFFERENT endpoint behaviours.  Two observations on the same
        # endpoint under the same key are no such conflation -- they differ
        # only in what the different inputs produced, which is exactly what
        # the comparison answers.
        by_endpoint = group_by_endpoint(collected)
        for group in sorted(by_endpoint.values(),
                            key=lambda records: [
                                str(r.get("observation_digest", ""))
                                for r in records]):
            if len(group) < 2:
                continue
            baseline = group[0]
            for probe in group[1:]:
                pair_key = _pair_key(baseline, probe)
                if pair_key in seen_pairs:
                    continue
                comparison = compare_response_observations(
                    baseline, probe, require_signature=False)
                if not unified and comparison.get("verdict") != "DELTA":
                    continue
                # The count describes the EVIDENCE, not this pass's additions.
                deltas += 1
                seen_pairs.add(pair_key)
                _store_comparison(
                    asset=str(baseline.get("asset", "")),
                    capability_id=str(baseline.get("capability_id", "")),
                    signature=str(baseline.get("differential_signature", "")),
                    baseline=baseline, probe=probe, comparison=comparison)
        # The count is the DISTINCT observations that took part in a
        # comparison, counted once across both grouping paths -- the two
        # paths see the same observations, so adding both would double
        # count them and understate how much evidence a delta rests on.
        counted = {record.get("observation_digest") for record in collected}
        state.differential_summary = {
            "observations_compared": len(counted),
            "deltas": sum(1 for result in state.differential_results
                          if str(result.get("verdict", "")) == "DELTA"),
        }
        self._refresh_family_differentials(state)
        return state

    def _refresh_family_differentials(self, state: SchedulerState) -> None:
        """Persist SAME/DELTA revisions for behavior-family evidence."""
        if str(state.plan.get("research_protocol", "")) != "multi-class-v1":
            return
        from agent.multi_class_research import (
            family_evidence_summary, load_family_evidence,
            refresh_family_differential_evidence)
        for approval in state.approvals:
            if approval.get("status") != "approved":
                continue
            root = Path(str((approval.get("operation") or {}).get(
                "root", "") or ""))
            if not root.is_dir():
                continue
            for existing in load_family_evidence(root):
                evidence_id = str(existing.get("evidence_id", ""))
                revised = refresh_family_differential_evidence(
                    root, evidence_id=evidence_id,
                    differential_results=state.differential_results)
                projected = revised or family_evidence_summary(existing)
                state.observations = tuple(
                    dataclasses.replace(
                        observation,
                        detail={**dict(observation.detail or {}),
                                "family_evidence": projected})
                    if str((observation.detail or {}).get(
                        "family_evidence", {}).get("evidence_id", "")) ==
                    evidence_id and str((observation.detail or {}).get(
                        "family_evidence", {}).get("evidence_digest", "")) !=
                    str(projected.get("evidence_digest", ""))
                    else observation
                    for observation in state.observations)
                if revised is not None:
                    state.events = self._record(state, ({
                        "event": "family_evidence_revised",
                        "evidence_id": evidence_id,
                        "analysis_revision": revised["analysis_revision"],
                        "supersedes_digest": revised["supersedes_digest"],
                    },))

    def _derive_reflection_context_follow_ups(
            self, state: SchedulerState) -> Dict[str, Any]:
        """Derive the marker request for every verbatim-reflecting endpoint.

        Anchored on the campaign's own value differential whose length
        change equals the input's own length difference -- the evidence a
        value is echoed verbatim.  A zero-difference pair (a swapped
        ordering) establishes nothing and is refused.  The marker is a
        benign self-describing string, never a payload that executes on
        retrieval, and the action parks for the operator's approval like
        every other target-facing operation.

        Returns the derivation summary; the plan is updated only when
        something was derived, and the gate is durable so the pass runs
        once per campaign.  A failure yields an empty summary and never
        fails the pass.
        """
        from agent.campaign_planner import capability_request_ceiling
        from agent.reflection_context_follow_up import (
            derive_reflection_context_follow_up)
        capability = "controlled_reflection_context_observation"
        try:
            summary = derive_reflection_context_follow_up(
                state, capability_id=capability,
                ceiling=capability_request_ceiling(capability))
        except Exception as exc:  # noqa: BLE001 - never fails a pass
            from agent.secret_redaction import redact_secrets
            detail = redact_secrets("%s: %s" % (
                type(exc).__name__, str(exc)[:240]))
            state.events = self._record(state, ({
                "event": "reflection_context_derivation_refused",
                "reason": detail},))
            return {"error": detail}
        state.plan = {**dict(state.plan),
                      "reflection_context_derived": sum(
                          1 for result in state.differential_results
                          if str(result.get("kind", "")) ==
                          "value_differential")}
        if summary.get("derived"):
            state.events = self._record(state, ({"event": "reflection_context_derived",
                              "derived": int(summary.get("derived", 0)),
                              "at": state.updated_utc},))
        return dict(summary)

    def _derive_behavioral_follow_ups(self,
                                      state: SchedulerState) -> Dict[str, Any]:
        """Derive the behavioural follow-ups the retained evidence names.

        A second observation for a DISTINCT vulnerability class the
        campaign's own durable response observations revealed -- a redirect
        destination derived from a client-supplied URL, a CSRF form's token
        binding, an access decision's identity binding.  The candidate is
        named by the observation that revealed the behaviour, never by a
        contract's generic placeholder, and the second value is the
        baseline's own value distinguished.

        Returns the derivation summary; the plan is updated only when the
        derivation added something, and the flag is set either way so the
        pass runs once per campaign.  A failure yields an empty summary and
        never fails the resume.
        """
        from agent.behavioral_follow_up import derive_behavioral_follow_up
        from agent.campaign_planner import capability_request_ceiling
        capability = "controlled_evidence_parameter_observation"
        try:
            summary = derive_behavioral_follow_up(
                state, data_dir=self.data_dir,
                capability_id=capability,
                ceiling=capability_request_ceiling(capability))
        except Exception:  # noqa: BLE001 - the derivation never fails a pass
            return {}
        state.behavioral_summary = dict(summary)
        state.plan = {**dict(state.plan),
                      "behavioral_follow_up_derived":
                          _anchored_observation_count(state),
                      "behavioral_follow_up_summary": dict(summary)}
        if summary.get("derived"):
            state.events = self._record(state, ({"event": "behavioral_follow_up_derived",
                              "derived": int(summary.get("derived", 0)),
                              "at": state.updated_utc},))
        return dict(summary)

    def _derive_surface_follow_ups(self, state: SchedulerState
                                   ) -> Dict[str, Any]:
        """Derive the next operation from the application surface.

        This is the evidence-grounded increment: the campaign reads the
        durable surface records an authorized response produced (same-origin
        endpoints, parameter names, GET forms) and adds ONE follow-up per
        asset for the strongest item the application itself named.  When the
        surface names nothing, nothing is derived and the dependent capability
        stays blocked.
        """
        from agent.application_surface import (
            load_application_surfaces, resolve_capability_inputs,
            resolution_to_selection_factor, surface_from_records)
        from agent.campaign_planner import capability_request_ceiling

        assets = [str(a.get("asset", ""))
                  for a in state.plan.get("assets") or ()]
        if not assets:
            return {"added": 0, "reason": "no planned assets"}
        try:
            surfaces = load_application_surfaces(
                data_dir=self.data_dir, program_id=str(state.program_id),
                assets=assets)
        except Exception as exc:  # noqa: BLE001 - derivation never breaks loop
            return {"added": 0, "reason": type(exc).__name__}
        if not surfaces:
            return {"added": 0, "reason": "no authorized surface evidence"}
        remaining = max(0, int(state.budgets.get(
            "campaign_request_limit", 0) or 0) - int(
                state.budgets.get("campaign_requests_spent", 0) or 0))
        if not remaining:
            return {"added": 0, "reason": "campaign budget exhausted"}
        max_add = min(remaining, 5)
        added = 0
        skipped = 0
        for asset in sorted(surfaces):
            if added >= max_add:
                break
            surface = surface_from_records(
                asset, str(state.program_id), surfaces[asset])
            surface_request_ids = {
                str(record.get("request_id", ""))
                for record in surfaces[asset]
                if str(record.get("request_id", ""))}
            parent_ids = [
                str(observation.observation_id)
                for observation in state.observations
                if str(observation.asset) == asset
                and str((observation.detail or {}).get(
                    "response_observation", {}).get("request_id", ""))
                in surface_request_ids]
            best = surface.best_get_parameter()
            openapi = surface.openapi_path()
            workflow = surface.form_workflow()
            if best is not None:
                capability_id = "controlled_evidence_parameter_observation"
                reason = ("the authorized response named parameter %r on %s; "
                          "the follow-up observes that exact parameter's "
                          "duplicate-binding semantics"
                          % (best[1], best[0]))
            elif openapi is not None:
                capability_id = "controlled_openapi_schema_observation"
                reason = ("the authorized response named its own schema path "
                          "%s" % openapi[0])
            elif workflow is not None:
                capability_id = "controlled_workflow_state_observation"
                reason = ("the authorized response declared a GET form at %s"
                          % workflow.get("action_path", ""))
            else:
                linked = surface.best_link_endpoint()
                if linked is None:
                    skipped += 1
                    continue
                capability_id = "controlled_public_endpoint_observation"
                reason = ("the application itself named the endpoint %s in an "
                          "authorized response; one bounded read observes "
                          "the parameters that endpoint declares"
                          % linked[0])
            resolution = resolve_capability_inputs(
                capability_id, asset, surface=surface)
            if not resolution.resolved:
                skipped += 1
                continue
            ceiling = capability_request_ceiling(capability_id)
            key = "%s|%s" % (asset, capability_id)
            if int((state.capability_requests or {}).get(key, 0) or 0) >= ceiling:
                skipped += 1
                continue
            provenance = resolution_to_selection_factor(resolution)
            plan_asset = next(
                (a for a in state.plan.get("assets") or ()
                 if str(a.get("asset", "")) == asset), None)
            if plan_asset is None:
                skipped += 1
                continue
            actions = plan_asset.setdefault("actions", [])
            resolved = dict(resolution.inputs)
            if any(str(a.get("stage", "")) == "validation"
                   and str(a.get("capability_id", "")) == capability_id
                   and dict(a.get("resolved_inputs") or {}) == resolved
                   for a in actions):
                skipped += 1
                continue
            actions.append({
                "capability_id": capability_id,
                "objective": ("evidence-grounded follow-up: %s" % reason),
                "execution_class": "class_3_target_facing_execution",
                "priority": len(actions),
                "expected_information_gain": 0.6,
                "expected_cost_requests": 1,
                "risk": "read-only observation",
                "prerequisites": (),
                "why_selected": reason,
                "resolved_inputs": resolved,
                "inputs_needed": [],
                "evidence_for": [],
                "selection_factors": {
                    "application_provenance": provenance,
                    "evidence_input_provenance": provenance.get(
                        "surface_provenance", {}),
                },
                "requires_request": True,
                "pinnable": True,
                "stage": "validation",
                "dependencies": parent_ids,
                "research_stage": "stage_a"
                if str(state.plan.get("research_protocol", "")) ==
                "multi-class-v1" else "",
                "vulnerability_families": (["parameter_pollution"]
                                           if "parameter" in capability_id
                                           else []),
                "applicability": {
                    "applicable": True,
                    "mode": "authorized_observation",
                    "reason": reason,
                } if str(state.plan.get("research_protocol", "")) ==
                "multi-class-v1" else {},
            })
            added += 1
            for coverage in state.coverage:
                if coverage.asset == asset:
                    coverage.state = CoverageState.PARTIALLY_ASSESSED.value
                    coverage.note = (
                        "an application-surface follow-up was derived from "
                        "the asset's authorized response")
        summary = {"added": added, "skipped": skipped,
                   "reason": "derived from durable surface records"
                   if added else "no surface item justified a follow-up"}
        if added:
            state.events = self._record(state, ({
                "event": "surface_follow_up_derived", **summary},))
            self.bots.recon_done(
                "application-surface follow-up derivation: %d operation(s)"
                % added, **summary)
        return summary

    def derive_follow_up_pass(self, state: SchedulerState
                              ) -> SchedulerState:
        """Convert promising candidate relationships into follow-up
        operations.

        Called when all first-pass operations have reached a terminal
        coverage state and the campaign is about to go terminal.  The
        derivation is deterministic and evidence-driven:

        * the candidate edges with the highest confidence (the ones whose
          source record has a completed observation with retained
          evidence) are selected first;
        * the evidence-driven input correlation reads the campaign's own
          retained observed-link evidence and names the (path, query key)
          pairs the application itself passed on the anchor assets;
        * a duplicate-key validation is derived ONLY for such an
          evidence-named pair, through the evidence-parameter capability's
          own 1-request ceiling -- a same-input re-run of the first pass's
          operator-chosen inputs observes nothing new and is never
          derived; stale re-run actions from the previous derivation are
          superseded (removed) in favor of the evidence-derived one;
        * when the retained evidence names no testable parameter for an
          asset, or when the validating capability has no live-executable
          input form in this campaign's transport, the edge is recorded
          as unresolved with the honest reason -- the relationship stays
          a hypothesis;
        * the campaign's budget gates the derivation: follow-ups are
          added only while the budget allows the additional request.

        The added actions flow through the normal prepare → approve →
        execute path with every gate.
        """
        from agent.campaign_planner import capability_request_ceiling
        from agent.chain_discovery import EdgeValidation

        if not state.candidate_edges and not state.approvals \
                and not state.observations:
            # Nothing to derive from: no relationships, no approved
            # operations whose captured observations could be compared, and
            # no authorized response surface.
            return state
        # The evidence-grounded application surface: ONE follow-up per asset
        # for the strongest endpoint, parameter or form the application's own
        # authorized response named.  It runs before the relationship
        # machinery because it does not require a pre-existing candidate edge.
        surface_summary = self._derive_surface_follow_ups(state)
        # Do not return here: the surface can add an evidence-derived
        # operation while the relationship pass still has a distinct
        # differential to derive.  Both are idempotent; the plan carries
        # both and no operation is duplicated.
        # The differential comparison costs no request, so it runs before
        # the request-budget gate below.
        state = self._compare_captured_observations(state)
        # The differential-binding follow-up: complete the
        # contract's two-request pair on every anchor asset.
        # The derivation itself costs no request.
        from agent.differential_follow_up import (
            derive_differential_follow_up)
        _diff_capability = (
            "controlled_duplicate_binding_differential")
        _spec_capability = (
            "controlled_duplicate_parameter_observation")
        _diff_ceiling = capability_request_ceiling(
            _diff_capability)
        differential_summary = derive_differential_follow_up(
            state, capability_id=_diff_capability,
            ceiling=_diff_ceiling,
            spec_capability=_spec_capability)
        # The behavioral follow-up: a second observation for the DISTINCT
        # vulnerability class the retained derived evidence named (a
        # redirect destination derived from a client-supplied URL, a
        # CSRF form's token binding, an access decision's identity
        # binding).  This is what input discovery beyond parameter-order
        # permutations means: the candidate is named by the campaign's own
        # retained response observation, never invented, and the request
        # runs through the same evidence-parameter contract and the same
        # gates.  The derivation itself costs no request.
        from agent.behavioral_follow_up import (
            derive_behavioral_follow_up)
        _behavior_capability = (
            "controlled_evidence_parameter_observation")
        _behavior_ceiling = capability_request_ceiling(
            _behavior_capability)
        behavioral_summary = derive_behavioral_follow_up(
            state, data_dir=self.data_dir,
            capability_id=_behavior_capability,
            ceiling=_behavior_ceiling)
        state.behavioral_summary = dict(behavioral_summary)
        state.plan = {**dict(state.plan),
                      "behavioral_follow_up_derived":
                          _anchored_observation_count(state),
                      # The pass owns its own cursor: recording it here (not in
                      # the callers) is what keeps the anchored-evidence gate
                      # and the pass in agreement, so a caller cannot set a
                      # cursor for work the pass did not do.
                      "follow_up_derived":
                          _anchored_observation_count(state),
                      "behavioral_follow_up_summary": dict(
                          behavioral_summary)}
        budget = state.budgets
        limit = int(budget.get("campaign_request_limit", 0) or 0)
        spent = int(budget.get("campaign_requests_spent", 0) or 0)
        remaining = max(0, limit - spent) if limit else 0
        if not remaining:
            # The budget is exhausted: the operator's explicit budget
            # authorization is needed before follow-up operations can be
            # scheduled.  The system asks through the input-request flow.
            question = ("the campaign budget is exhausted (%d of %d "
                        "requests spent); enter the additional number of "
                        "requests to authorize for the follow-up pass"
                        % (spent, limit))
            reason = ("per-operation approvals do not silently override "
                      "the campaign budget; a budget increase requires "
                      "the operator's explicit authorization")
            request_id = self.collaborators.raise_input(
                asset="", action={}, question=question, reason=reason,
                metadata={"purpose": "budget_authorization",
                          "spent": spent, "limit": limit})
            state.input_requests += (
                {"request_id": request_id, "asset": "",
                 "question_kind": "budget_authorization",
                 "status": "pending",
                 "question": question,
                 "reason": reason},)
            state.parked += ({"opid": "opid-budget-auth",
                              "asset": "", "capability_id": "",
                              "waiting_on": request_id,
                              "kind": "input",
                              "purpose": "budget_authorization"},)
            state.events = self._record(state, ({"event": "budget_authorization_requested",
                              "spent": spent, "limit": limit},))
            state.status = CampaignStatus.AWAITING_INPUT.value
            state.terminal_reason = (
                "the campaign budget is exhausted (%d of %d); the "
                "operator's budget authorization is needed for the "
                "follow-up pass" % (spent, limit))
            self._persist(state)
            return state

        # Group the edges by their validation potential: edges whose
        # source record has a completed (retained-evidence) observation
        # are the most promising.
        # The assets with completed live executions: the edge is anchored
        # when either of its endpoint ASSETS has a completed execution
        # (the edge connects hypotheses; the hypotheses' assets are where
        # the evidence lives).
        executed_assets = {
            obs.asset for obs in state.observations
            if obs.detail.get("execution_class") ==
            "class_3_target_facing_execution"
            and obs.kind == "observation"}
        by_id = {}
        for obs in state.observations:
            by_id[obs.observation_id] = obs
        validated = []
        for edge_data in state.candidate_edges:
            validation = next(
                (v for v in state.edge_validations
                 if v.get("edge_id") == edge_data.get("edge_id")), None)
            if validation is None or validation.get("status") != "hypothetical":
                continue
            source_id = str(edge_data.get("source_id", ""))
            target_id = str(edge_data.get("target_id", ""))
            source_rec = by_id.get(source_id)
            target_rec = by_id.get(target_id)
            source_asset = str(source_rec.asset) if source_rec else ""
            target_asset = str(target_rec.asset) if target_rec else ""
            # The edge is anchored when either endpoint asset has a
            # completed live execution with retained evidence.
            if source_asset not in executed_assets and \
                    target_asset not in executed_assets:
                continue
            validated.append((edge_data, validation,
                              source_asset or target_asset,
                              source_id, target_id))
        if not validated:
            state.events = self._record(state, ({"event": "follow_up_derivation_empty",
                              "reason": "no edge is anchored on a "
                                        "completed observation"},))
            return state

        # Select the most promising edges within the budget remaining.
        validated.sort(key=lambda triple: -float(
            triple[0].get("confidence", 0)))
        # The evidence-driven input correlation: the retained observed-link
        # sets name (path, query key) pairs the application itself passed.
        # A duplicate-key validation is justified ONLY for such a pair --
        # re-running the first pass's operator-chosen inputs would observe
        # nothing new, and the capability ceiling correctly refuses it.
        from agent.evidence_input_correlation import correlate_evidence_inputs
        correlated = correlate_evidence_inputs(
            data_dir=self.data_dir, program_id=str(state.program_id),
            assets=[str(a.get("asset", ""))
                    for a in state.plan.get("assets") or ()])
        # The URL surface: the parameters the evidence observed the
        # application passing a URL through.  A named surface is the only
        # justified input for the server-side fetch observation -- the
        # system never invents a fetch target.  An operator-supplied
        # answer (the fetched input) is an equally legitimate source: it
        # is operator-approved, not inferred.
        from agent.evidence_input_correlation import url_surface_candidates
        url_surface = url_surface_candidates(
            data_dir=self.data_dir, program_id=str(state.program_id),
            assets=[str(a.get("asset", ""))
                    for a in state.plan.get("assets") or ()],
            allowed_hosts=tuple(state.plan.get("allowed_fetch_hosts") or ()))
        operator_fetch = dict(state.plan.get("operator_fetch_input") or {})
        if operator_fetch.get("asset") and operator_fetch.get("url_key")                 and operator_fetch.get("url_value"):
            operator_asset = str(operator_fetch["asset"])
            surface = [{"asset": operator_asset,
                        "url_key": str(operator_fetch["url_key"]),
                        "url_value": str(operator_fetch["url_value"]),
                        "target_path": str(
                            operator_fetch.get("target_path", "/")),
                        "observed_url": "operator-supplied fetch input",
                        "observation_id": "operator",
                        "source_set_digest": "operator-approved input",
                        "link_kind": "operator_input"}]
            url_surface = {**url_surface, operator_asset: surface}
        added = 0
        differential_added = 0
        derived_pairs = set()
        superseded = 0
        unresolved_no_evidence = 0
        unresolved_no_transport = 0
        for edge_data, validation, anchor_asset, source_id, target_id in validated:
            if added >= remaining:
                break
            # The follow-up runs on the anchor asset (the one with the
            # completed execution), not the other endpoint.
            target_asset = anchor_asset
            capability_id = str(edge_data.get("validation_capability_id", ""))
            if not capability_id:
                continue
            # The superseded re-runs: the previous derivation added
            # validation actions that repeated the first pass's exact
            # inputs -- they observe nothing new and the ceiling blocks
            # them.  They are removed (idempotently) in favor of the
            # evidence-derived validation.
            for plan_asset in state.plan.get("assets") or ():
                if str(plan_asset.get("asset", "")) != target_asset:
                    continue
                stale = [a for a in plan_asset.get("actions") or ()
                         if a.get("stage") == "validation"
                         and a.get("capability_id")
                         == "controlled_duplicate_parameter_observation"]
                if stale:
                    plan_asset["actions"] = [
                        a for a in plan_asset["actions"] if a not in stale]
                    superseded += len(stale)
                    for cov in state.coverage:
                        if cov.asset == target_asset:
                            cov.state = CoverageState.PARTIALLY_ASSESSED.value
                            cov.note = ("the same-input validation re-run "
                                        "was superseded by the "
                                        "evidence-driven derivation")
            if capability_id != "controlled_duplicate_parameter_observation":
                # The other validating capabilities need what this
                # campaign's single-principal, read-only transport cannot
                # supply (a second principal, a declared workflow position,
                # a mutating method): the relationship stays a hypothesis
                # and the refusal names the real reason.
                unresolved_no_transport += 1
                state.unresolved_transitions += ({
                    "edge_id": edge_data.get("edge_id", ""),
                    "asset": target_asset,
                    "reason": ("the validating capability %s has no "
                               "live-executable input form in this "
                               "campaign's single-principal read-only "
                               "transport; the relationship remains a "
                               "hypothesis" % capability_id)},)
                continue
            candidates = correlated.get(target_asset) or ()
            if not candidates:
                unresolved_no_evidence += 1
                state.unresolved_transitions += ({
                    "edge_id": edge_data.get("edge_id", ""),
                    "asset": target_asset,
                    "reason": ("the campaign's retained evidence names no "
                               "testable parameter for %s; the first pass's "
                               "operator-chosen inputs were already observed "
                               "and a same-input re-run would establish "
                               "nothing new" % target_asset)},)
                continue
            # The evidence-parameter capability has its own 1-request
            # ceiling per asset; when it is already consumed, the ceiling
            # correctly blocks any further evidence-derived observation.
            evidence_capability = "controlled_evidence_parameter_observation"
            cap_key = "%s|%s" % (target_asset, evidence_capability)
            # The ledger of record is the scheduler's own
            # capability_requests map -- the same store _ceiling_reached
            # enforces at scheduling time; reading any other map here
            # would let the derivation derive what the ceiling refuses.
            cap_spent = int((state.capability_requests or {})
                            .get(cap_key, 0) or 0)
            ceiling = capability_request_ceiling(evidence_capability)
            if cap_spent >= ceiling:
                state.unresolved_transitions += ({
                    "edge_id": edge_data.get("edge_id", ""),
                    "asset": target_asset,
                    "reason": ("the capability contract's ceiling (%d "
                               "request(s)) is already consumed for %s; "
                               "the cross-asset relationship remains a "
                               "hypothesis until a capability with a "
                               "higher ceiling or a different validation "
                               "approach is available"
                               % (ceiling, target_asset))},)
                continue
            pair_key = (target_asset, evidence_capability)
            if pair_key in derived_pairs:
                continue
            # Find the plan asset and add the validation action.
            for plan_asset in state.plan.get("assets") or ():
                if str(plan_asset.get("asset", "")) != target_asset:
                    continue
                actions = plan_asset.setdefault("actions", [])
                # Idempotence: an identical validation action (same
                # capability, same derived inputs) is never appended twice,
                # so repeated derivation passes stay one-to-one.
                candidate = candidates[0]
                inputs = {"query_key": candidate.query_key,
                          "first_value": "notes",
                          "second_value": "files",
                          "target_path": candidate.target_path}
                already = next(
                    (a for a in actions
                     if a.get("stage") == "validation"
                     and a.get("capability_id") == evidence_capability
                     and dict(a.get("resolved_inputs") or {}) == inputs),
                    None)
                if already is not None:
                    break
                # The validation action: the evidence-named key on the
                # evidence-named path, with the capability's own benign
                # marker values; the provenance records exactly which
                # retained observation names the input.
                unified = str(state.plan.get(
                    "research_protocol", "")) == "multi-class-v1"
                validation_action = {
                    "capability_id": evidence_capability,
                    "objective": ("validate the cross-asset %s "
                                  "relationship discovered by the first "
                                  "pass, with the parameter the retained "
                                  "evidence observed this asset passing"
                                  % edge_data.get("relationship", "enables")),
                    "execution_class": "class_3_target_facing_execution",
                    "priority": len(actions),
                    "expected_information_gain": 0.5,
                    "expected_cost_requests": 1,
                    "risk": "read-only observation",
                    "prerequisites": (),
                    "why_selected": ("the retained response evidence names "
                                     "the query key %r on %s; the "
                                     "validation observes the key's "
                                     "duplicate-binding semantics where "
                                     "the application itself uses it"
                                     % (candidate.query_key,
                                        candidate.target_path)),
                    "resolved_inputs": inputs,
                    "inputs_needed": [],
                    "evidence_for": [],
                    "selection_factors": {
                        "evidence_input_provenance": candidate.to_dict()},
                    "requires_request": True,
                    "pinnable": True,
                    "stage": "validation",
                    "dependencies": [source_id, target_id],
                    "research_stage": "stage_a" if unified else "",
                    "vulnerability_families": (
                        ["parameter_pollution"] if unified else []),
                    "applicability": {
                        "applicable": True, "mode": "authorized_observation",
                        "reason": "the retained evidence named this exact path and query key",
                    } if unified else {},
                }
                actions.append(validation_action)
                derived_pairs.add(pair_key)
                added += 1
                # Update the coverage state so the asset is re-scheduled.
                for cov in state.coverage:
                    if cov.asset == target_asset:
                        cov.state = CoverageState.PARTIALLY_ASSESSED.value
                        cov.note = ("an evidence-derived validation-stage "
                                    "follow-up was derived from the first "
                                    "pass's retained evidence")
                break
        # The server-side-fetch derivation: for every anchor asset whose
        # retained evidence names a URL-carrying parameter (the application
        # itself passes a URL through it), derive one fetch observation
        # sending an operator-approved absolute URL.  This is the security
        # test the passive observations cannot make: it observes whether
        # the server reaches the client-supplied URL.
        fetch_capability = "controlled_server_side_fetch_observation"
        fetch_added = 0
        fetch_unresolved = 0
        for anchor_asset in sorted(url_surface):
            if added + fetch_added >= remaining:
                break
            surfaces = url_surface[anchor_asset]
            if not surfaces:
                continue
            cap_key = "%s|%s" % (anchor_asset, fetch_capability)
            cap_spent = int((state.capability_requests or {}).get(
                cap_key, 0) or 0)
            if cap_spent >= capability_request_ceiling(fetch_capability):
                fetch_unresolved += 1
                state.unresolved_transitions += ({
                    "edge_id": "",
                    "asset": anchor_asset,
                    "reason": ("the capability contract's ceiling (%d "
                               "request(s)) is already consumed for %s; the "
                               "evidence-named fetch surface remains a "
                               "hypothesis" % (capability_request_ceiling(
                                   fetch_capability), anchor_asset))},)
                continue
            for plan_asset in state.plan.get("assets") or ():
                if str(plan_asset.get("asset", "")) != anchor_asset:
                    continue
                actions = plan_asset.setdefault("actions", [])
                surface = surfaces[0]
                fetch_inputs = {"url_key": surface["url_key"],
                                "url_value": surface["url_value"],
                                "target_path": surface["target_path"]}
                already = next(
                    (a for a in actions
                     if a.get("stage") == "validation"
                     and a.get("capability_id") == fetch_capability
                     and dict(a.get("resolved_inputs") or {}) ==
                     fetch_inputs),
                    None)
                if already is not None:
                    break
                unified = str(state.plan.get(
                    "research_protocol", "")) == "multi-class-v1"
                parent_ids = ()
                if unified:
                    from agent.multi_class_research import (
                        resolve_evidence_parent_ids)
                    parent_ids = resolve_evidence_parent_ids(
                        state.observations, asset=anchor_asset,
                        evidence_id=str(surface.get("observation_id", "")),
                        source_digest=str(surface.get(
                            "source_set_digest", "")))
                actions.append({
                    "capability_id": fetch_capability,
                    "objective": ("observe whether the server reaches the "
                                  "client-supplied URL: the retained "
                                  "evidence observed %s passing %s"
                                  % (anchor_asset, surface["url_key"])),
                    "execution_class": "class_3_target_facing_execution",
                    "priority": len(actions),
                    "expected_information_gain": 0.9,
                    "expected_cost_requests": 1,
                    "risk": "read-only observation",
                    "prerequisites": (),
                    "why_selected": ("the retained response evidence "
                                     "observed the application passing an "
                                     "absolute URL through %s on %s; the "
                                     "fetch observation tests whether the "
                                     "server reaches it"
                                     % (surface["url_key"],
                                        surface["target_path"])),
                    "resolved_inputs": fetch_inputs,
                    "inputs_needed": [],
                    "evidence_for": [],
                    "selection_factors": {
                        "url_surface_provenance": dict(surface)},
                    "requires_request": True,
                    "pinnable": True,
                    "stage": "validation",
                    "dependencies": parent_ids,
                    "research_stage": "stage_a" if unified else "",
                    "vulnerability_families": ["ssrf"] if unified else [],
                    "applicability": {
                        "applicable": True, "mode": "authorized_observation",
                        "reason": "the retained evidence named an absolute-URL-valued input",
                    } if unified else {},
                })
                fetch_added += 1
                for cov in state.coverage:
                    if cov.asset == anchor_asset:
                        cov.state = CoverageState.PARTIALLY_ASSESSED.value
                        cov.note = ("a server-side-fetch validation was "
                                    "derived from the retained evidence's "
                                    "URL-carrying parameter")
                break
        # The operator-supplied fetch input: when the retained evidence
        # names no URL-carrying parameter, the fetch observation cannot be
        # derived from evidence, so the campaign asks the operator for the
        # exact parameter and URL rather than inventing one.  The answer
        # is operator-approved input, not authority.
        if fetch_added == 0 and not url_surface:
            operator_fetch = dict(state.plan.get("operator_fetch_input")
                                  or {})
            if not operator_fetch and not any(
                    r.get("question_kind") == "fetch_input"
                    and r.get("status") == "pending"
                    for r in state.input_requests):
                anchor = next((str(a.get("asset", ""))
                               for a in state.plan.get("assets") or ()
                               if any(c.asset == str(a.get("asset", ""))
                                      and c.state not in _TERMINAL_COVERAGE
                                      for c in state.coverage)), "")
                question = ("the campaign's retained evidence names no "
                            "URL-carrying parameter, so no server-side fetch "
                            "observation can be derived. Provide the exact "
                            "query parameter, the absolute URL to fetch, and "
                            "the in-scope asset carrying them (the operator "
                            "approves the exact request).")
                reason = ("the fetch observation tests a security property; "
                          "the system refuses to invent the URL parameter, "
                          "the URL or the asset")
                request_id = self.collaborators.raise_input(
                    asset=anchor, action={}, question=question, reason=reason,
                    metadata={"purpose": "fetch_input"})
                state.input_requests += (
                    {"request_id": request_id, "asset": anchor,
                     "question_kind": "fetch_input", "status": "pending",
                     "question": question,
                     "reason": reason,
                     "inputs_needed": ["url_key", "url_value",
                                       "hostname"]},)
                state.parked += ({"opid": "opid-fetch-input",
                                  "asset": anchor, "capability_id": "",
                                  "waiting_on": request_id,
                                  "kind": "input",
                                  "purpose": "fetch_input"},)
                state.events = self._record(state, ({"event": "fetch_input_requested",
                                  "request_id": request_id,
                                  "asset": anchor},))
        self.bots.recon_done(
            "evidence-driven follow-up derivation: %d validation(s) "
            "derived from the retained evidence" % added,
            added=added, superseded=superseded)
        state.events = self._record(state, ({"event": "follow_up_derived", "added": added,
                          "budget_remaining": max(0, remaining - added),
                          "superseded_same_input_re_runs": superseded,
                          "unresolved_no_evidence_parameter":
                              unresolved_no_evidence,
                          "unresolved_no_live_transport":
                              unresolved_no_transport,
                          "fetch_derived": fetch_added,
                          "fetch_unresolved": fetch_unresolved},))
        # Idempotence across derivation passes: the same edge under the
        # same honest reason is recorded once, not once per pass.
        seen_unresolved = set()
        deduplicated = []
        for entry in state.unresolved_transitions:
            key = (str(entry.get("edge_id", "")),
                   str(entry.get("reason", "")))
            if key in seen_unresolved:
                continue
            seen_unresolved.add(key)
            deduplicated.append(entry)
        state.unresolved_transitions = tuple(deduplicated)
        state.plan["follow_up_evidence_derived"] = True
        return state

    def _write_report(self, state: SchedulerState) -> Dict[str, Any]:
        report = self.build_report(state)
        path = self.root / "report.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(report, sort_keys=True,
                             indent=2).encode("utf-8")
        handle, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                            prefix=".report-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            for attempt in range(4):
                try:
                    os.replace(tmp_name, path)
                    break
                except PermissionError:
                    if attempt == 3:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return report

    def build_report(self, state: SchedulerState) -> Dict[str, Any]:
        """The reproducible final report.

        It distinguishes demonstrated behavior from hypotheses, records
        negative results without overstating them, lists every pending
        operator request and approval, and states what remains unknown for
        every asset.
        """
        from agent.multi_class_research import public_evidence_projection
        observations = list(state.observations)
        public_observations = [public_evidence_projection(o.to_dict())
                               for o in observations]
        report = {
            "schema_version": SCHEDULER_SCHEMA_VERSION,
            "campaign_id": state.campaign_id,
            "program_id": state.program_id,
            "mode": state.mode,
            "status": state.status,
            "terminal_reason": state.terminal_reason,
            "generated_utc": _utc_now(),
            "scope": {
                "source": (state.plan.get("scope_source") or ""),
                "complete": bool(state.plan.get("scope_complete")),
                "eligible_assets": len(state.plan.get("assets") or ()),
                "excluded_assets": [
                    {"asset": e.get("asset"), "reason": e.get("reason")}
                    for e in state.plan.get("excluded_assets") or ()],
            },
            "budgets": {"plan": dict(state.plan.get("budget") or {}),
                        "spent": dict(state.budgets)},
            "coverage": [c.to_dict() for c in state.coverage],
            "research_protocol": str(state.plan.get("research_protocol", "")),
            "research_state": dict(state.research_state),
            "family_coverage": [dict(v) for v in state.family_coverage],
            "evidence_provenance": public_observations,
            "demonstrated": [public for public, observation in zip(
                public_observations, observations)
                             if observation.kind in (
                                 "confirmed_finding", "observation")],
            "hypotheses": [dict(h) for h in state.hypotheses],
            "chains": [dict(c) for c in state.chains],
            "candidate_findings": [dict(f) for f in
                                   state.candidate_findings],
            "verification_requests": [dict(r) for r in
                                      state.verification_requests],
            "verification_outcomes": [dict(o) for o in
                                      state.verification_outcomes],
            "candidate_relationships": [
                {"edge": dict(e), "validation": dict(v)}
                for e, v in zip(state.candidate_edges,
                                state.edge_validations)],
            "follow_up_proposals": [dict(p) for p in
                                    state.follow_up_proposals],
            "differential_results": [dict(d) for d in
                                     state.differential_results],
            "differential_summary": dict(state.differential_summary),
            "behavioral_summary": dict(state.behavioral_summary),
            "unresolved_transitions": [dict(u) for u in
                                       state.unresolved_transitions],
            "negative_results": [public for public, observation in zip(
                public_observations, observations)
                                 if observation.kind in (
                                     "negative", "inconclusive")],
            "pending_operator_requests": [
                {"request_id": r.get("request_id"), "asset": r.get("asset"),
                 "question_kind": r.get("question_kind"),
                 "status": r.get("status")}
                for r in state.input_requests
                if r.get("status") == "pending"],
            "pending_approvals": [
                {"fingerprint": a.get("fingerprint"),
                 "asset": a.get("asset"),
                 "capability_id": a.get("capability_id"),
                 "status": a.get("status")}
                for a in state.approvals if a.get("status") == "pending"],
            "unresolved": [{"asset": c.asset, "state": c.state,
                            "waiting_on": c.waiting_on,
                            "reason": c.note}
                           for c in state.coverage
                           if c.state in _PARKED_COVERAGE
                           or c.state == CoverageState.DEFERRED_BUDGET.value],
            "what_remains_unknown": [
                {"asset": c.asset,
                 "assessed_capabilities": list(c.capabilities_assessed),
                 "statement": "the listed capabilities ran; unlisted ones were "
                              "not assessed for this asset, which is not a "
                              "statement that the asset is secure"}
                for c in state.coverage],
            "events": list(state.events),
        }
        return public_evidence_projection(report)

    def report_path(self) -> Path:
        """The durable report's location, without reading it.

        A caller deciding whether the report is worth loading needs to know
        it EXISTS before paying for it -- the live campaign's report is 53 MB.
        """
        return self.root / "report.json"

    def report(self) -> Optional[Dict[str, Any]]:
        """The persisted report, when the campaign has produced one.

        The GUI reads this on every console view, so a decode failure here is
        an operator-visible failure.  The write is atomic, and this read rides
        out the same transient replace race the state read does.
        """
        path = self.report_path()
        if not path.is_file():
            return None
        last_error: Optional[ValueError] = None
        for attempt in range(4):
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except ValueError as exc:
                last_error = exc
                time.sleep(0.05 * (attempt + 1))
        raise last_error if last_error is not None else             ValueError("the campaign report could not be read")

    # -- helpers -------------------------------------------------------------------

    def _is_stopped(self) -> bool:
        return bool(self._stop is not None and self._stop.is_set())

    def _observation_id(self, state: SchedulerState, asset: str,
                        action: Mapping[str, Any]) -> str:
        material = "%s|%s|%s|%d" % (state.campaign_id, asset,
                                    action.get("capability_id", ""),
                                    len(state.observations) + 1)
        return "obs-" + hashlib.sha256(
            material.encode("utf-8")).hexdigest()[:12]


def _chains_from_dicts(payloads: Sequence[Mapping[str, Any]]) -> Tuple[Any, ...]:
    from agent.vuln_chain import CandidateChain, ChainTransition

    out: List[Any] = []
    for payload in payloads:
        out.append(CandidateChain(
            chain_id=str(payload.get("chain_id", "")),
            campaign_id=str(payload.get("campaign_id", "")),
            title=str(payload.get("title", "")),
            transitions=tuple(ChainTransition(
                source=str(t.get("source", "")),
                target=str(t.get("target", "")),
                edge_type=str(t.get("edge_type", "")),
                precondition=str(t.get("precondition", "")),
                evidence_refs=tuple(str(x) for x in
                                    t.get("evidence_refs") or ()),
                demonstrated=bool(t.get("demonstrated", False)))
                for t in payload.get("transitions") or ()),
            impact=str(payload.get("impact", "")),
            conditions=tuple(str(c) for c in
                             payload.get("conditions") or ()),
            missing_links=tuple(str(m) for m in
                                payload.get("missing_links") or ()),
            contradictions=tuple(str(c) for c in
                                 payload.get("contradictions") or ()),
            scope_blockers=tuple(str(s) for s in
                                 payload.get("scope_blockers") or ()),
            approval_required=bool(payload.get("approval_required", False)),
            # Preserve the composer's evidence-based outcome through the
            # dedup round trip.  Omitting this silently reconstructed every
            # demonstrated chain as a hypothesis on every production caller.
            status=str(payload.get("status", "hypothesis"))))
    return tuple(out)


def _persist_operator_identity(data_dir: Path,
                               values: Mapping[str, str]) -> None:
    """Record the operator's research identity at the tree level.

    The first supplied value wins as the handle (the request names exactly
    one field); the recording is dated for the audit trail.
    """
    handle = next((str(v).strip() for v in values.values()
                   if str(v).strip()), "")
    if not handle:
        return
    identity_path = Path(data_dir) / "operator_identity.json"
    payload = {"hackerone_research_handle": handle,
               "recorded_utc": _utc_now()}
    identity_path.write_text(json.dumps(payload, indent=2, sort_keys=True),
                             encoding="utf-8")


def _response_status_of(observation: Any) -> Optional[int]:
    """The retained HTTP status of an observation, when it carries one."""
    detail = getattr(observation, "detail", None)
    if not isinstance(detail, Mapping):
        return None
    response = detail.get("response_observation") or {}
    for container in (detail, response):
        if not isinstance(container, Mapping):
            continue
        for name in ("status_code", "response_status"):
            if name not in container or container[name] is None:
                continue
            try:
                return int(container[name])
            except (TypeError, ValueError):
                return None
    return None


def _response_is_incomparable(observation: Any) -> bool:
    status = _response_status_of(observation)
    return status is not None and (status == 0 or status >= 400)


def _anchored_observation_count(state: Any) -> int:
    """How many OBSERVATIONS anchor an evidence-driven follow-up.

    An anchor is a completed first-pass request that retained derived
    evidence, and there are two durable ways that happens: the execution
    path recorded it as an ``observation``, or the asset's own prepared
    root carries a retained response observation (which a redirect's
    ``inconclusive`` classification does not erase -- the derived facts are
    on disk either way).

    This count MUST match the behavioural derivation's anchor condition, or
    the adaptive gate under-counts and a newly-retained redirect never
    re-derives -- which is exactly what happened on the live Insightly
    campaign, where a 302 with a captured ``Location`` left the count
    unchanged and the ``open_redirect`` follow-up stranded.
    """
    anchored: set = set()
    for observation in getattr(state, "observations", ()) or ():
        detail = getattr(observation, "detail", None) or {}
        if str(detail.get("execution_class", "")) != \
                "class_3_target_facing_execution":
            continue
        if int(getattr(observation, "request_cost", 0) or 0) <= 0:
            continue
        asset = str(getattr(observation, "asset", ""))
        if str(getattr(observation, "kind", "")) == "observation":
            anchored.add(asset)
            continue
        root = None
        for approval in getattr(state, "approvals", ()) or ():
            if str(approval.get("asset", "")) != asset:
                continue
            candidate = str((approval.get("operation") or {}).get(
                "root", "") or "")
            if candidate:
                root = candidate
                break
        if root and _root_retained_response_observation(root):
            anchored.add(asset)
    return len(anchored)


def _root_retained_response_observation(root: str) -> bool:
    """Did this prepared root retain at least one derived observation?"""
    from pathlib import Path as _Path

    directory = _Path(str(root or "")) / "response_observations"
    if not directory.is_dir():
        return False
    return any(directory.glob("*.json"))


def _completion_reason(state: SchedulerState) -> str:
    """What the campaign actually established, and what it did not.

    ``every eligible asset reached a terminal coverage state`` is not a
    completion statement: it says the loop stopped, not what the loop found.
    A campaign that ran tests and could not interpret them must say so, and
    must name what remains untested, so the operator is never handed a
    completion that implies more coverage than exists.
    """
    inconclusive = [str(c.asset) for c in state.coverage
                    if c.state == CoverageState.TESTED_INCONCLUSIVE.value]
    partial = [str(c.asset) for c in state.coverage
               if c.state == CoverageState.PARTIALLY_ASSESSED.value]
    not_assessed = [str(c.asset) for c in state.coverage
                    if c.state in (CoverageState.NOT_ASSESSED.value,
                                   CoverageState.PLANNED.value,
                                   CoverageState.READY.value,
                                   CoverageState.RUNNING.value)]
    deferred = [str(c.asset) for c in state.coverage
                if c.state == CoverageState.DEFERRED_BUDGET.value]
    parts = ["the campaign's planned work is exhausted"]
    if deferred:
        # An asset deferred for a rate window or a budget is not an asset that
        # was tested and found wanting; it is one a unit could not test.  Naming
        # it is the difference between "no vulnerability was found" and "the
        # test never ran", which are not the same statement.
        parts.append(
            "%d asset(s) were deferred (budget or rate window) with work "
            "outstanding: %s" % (len(deferred),
                                 ", ".join(sorted(deferred)[:8])))
    if deferred:
        # An asset deferred for a rate window or a budget is not an asset that
        # was tested and found wanting; it is one a unit could not test.  Naming
        # it is the difference between "no vulnerability was found" and "the
        # test never ran", which are not the same statement.
        parts.append(
            "%d asset(s) were deferred (budget or rate window) with work "
            "outstanding: %s" % (len(deferred),
                                 ", ".join(sorted(deferred)[:8])))
    if inconclusive:
        parts.append(
            "%d asset(s) were tested without interpreting the response "
            "(tested_inconclusive): %s" % (len(inconclusive),
                                           ", ".join(sorted(inconclusive)[:8])))
    if partial:
        parts.append(
            "%d asset(s) remain partially assessed: %s"
            % (len(partial), ", ".join(sorted(partial)[:8])))
    if not_assessed:
        # An asset that never reached a test at all is the largest gap, and
        # omitting it is how an untested asset disappears from a completion.
        parts.append(
            "%d asset(s) were never assessed: %s"
            % (len(not_assessed),
               ", ".join(sorted(not_assessed)[:8])))
    if not inconclusive and not partial and not not_assessed:
        parts.append("every asset reached a terminal coverage state")
    parts.append("residual coverage gaps and unresolved hypotheses are "
                 "recorded on the campaign, not inferred from this status")
    return "; ".join(parts)


def _reflection_needs_derivation(state: Any) -> bool:
    """Revisit reflection derivation when the differential evidence grows.

    The former one-shot boolean was set even when the first pass found no
    differential, which made a later real value differential permanently
    invisible to the reflection-context capability.
    """
    current = sum(1 for result in getattr(state, "differential_results", ()) or ()
                  if str(result.get("kind", "")) == "value_differential")
    recorded = (getattr(state, "plan", None) or {}).get(
        "reflection_context_derived")
    if recorded is None:
        return True
    if isinstance(recorded, bool):
        return current > 0
    try:
        return current > int(recorded)
    except (TypeError, ValueError):
        return current > 0


def _behavioral_needs_derivation(state: Any) -> bool:
    """True when the anchor set has grown since the last derivation.

    A boolean flag made the behavioural pass one-shot, so a campaign that
    derived nothing before its first request completed never derived
    anything at all -- the derivation had to ADAPT to arriving evidence.
    The live Insightly campaign hit exactly this: it derived nothing on its
    first idle pass (no baseline had completed), set the flag, and then
    never derived again even after two requests completed and named
    candidates.  The derivation itself is idempotent per record, so
    re-running it on growth is safe and is the point of the pass.
    """
    recorded = (getattr(state, "plan", None) or {}).get(
        "behavioral_follow_up_derived")
    if recorded is None:
        return True
    try:
        recorded_anchors = int(recorded)
    except (TypeError, ValueError):
        # The legacy boolean shape: True/False from before the count.
        return not bool(recorded)
    return _anchored_observation_count(state) > recorded_anchors


def _asset_has_interpretable_evidence(
        state: Any, asset: str) -> bool:
    """Did this asset retain evidence that answers the capability's question?

    ``ASSESSED_NO_SUPPORTED_FINDING`` is a CONCLUSION -- it says the tests ran
    and the application's behaviour did not support the semantic the
    capability establishes.  It requires at least one retained observation
    (``kind == "observation"``) whose retention the campaign can point at.
    When every request-issuing observation was ``inconclusive``, the honest
    state is ``TESTED_INCONCLUSIVE``: the tests ran and the question is
    unanswered.

    This is the gate that keeps the two apart.  The live Logitech campaign had
    36 requests, 36 ``inconclusive`` observations and 36 of 36
    ``ASSESSED_NO_SUPPORTED_FINDING``, which is an overclaim the Phase 9
    acceptance criteria forbid: a campaign may not translate inconclusive
    into tested.
    """
    for observation in getattr(state, "observations", ()) or ():
        if str(getattr(observation, "asset", "")) != str(asset):
            continue
        if str(getattr(observation, "kind", "")) != "observation":
            continue
        detail = getattr(observation, "detail", None) or {}
        if str(detail.get("execution_class", "")) != \
                "class_3_target_facing_execution":
            continue
        if int(getattr(observation, "request_cost", 0) or 0) > 0:
            return True
    return False


def _honest_asset_state(state: Any, coverage: Any) -> str:
    """The coverage state an exhausted asset has EARNED, not the one planned.

    The exhaustion path closes every asset as
    ``ASSESSED_NO_SUPPORTED_FINDING``; this function reads the asset's own
    retained evidence and returns ``ASSESSED_NO_SUPPORTED_FINDING`` only when
    there is evidence to support the conclusion, and
    ``TESTED_INCONCLUSIVE`` otherwise.  A confirmed finding still wins
    outright -- exhaustion never downgrades one.
    """
    if str(getattr(coverage, "last_outcome", "")) == "confirmed_finding":
        return CoverageState.CONFIRMED_FINDING.value
    if _asset_has_interpretable_evidence(state, coverage.asset):
        return CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value
    # No request-issuing observation means the asset was never tested.  A
    # campaign whose evidence named no input for it must say "not assessed",
    # not "tested inconclusive": the latter still claims a test ran.
    attempted = any(
        str(getattr(observation, "asset", "")) == str(coverage.asset)
        and int(getattr(observation, "request_cost", 0) or 0) > 0
        and str((getattr(observation, "detail", None) or {}).get(
            "execution_class", "")) == "class_3_target_facing_execution"
        for observation in getattr(state, "observations", ()) or ())
    if not attempted and int(getattr(coverage, "requests_spent", 0) or 0) <= 0:
        return CoverageState.NOT_ASSESSED.value
    return CoverageState.TESTED_INCONCLUSIVE.value


def _full_pass_needs_derivation(state: Any) -> bool:
    """True when the follow-up pass should (re-)run on this campaign.

    The pass used to hang off ``_settle``'s terminal-only path
    (``all_terminal and not plan['follow_up_derived']``), so a RUNNING
    campaign with retained evidence never ran it: the live Booking.com
    campaign carried 22,569 candidate edges, 27 already-approved follow-ups
    and zero derived actions, because it was running rather than finished.

    The gate is now the same anchored-evidence cursor the behavioural pass
    uses: re-run when the anchor set has grown since the last pass, and once
    unconditionally for a campaign that has never run it.  The pass is
    idempotent per (asset, capability, inputs) -- it supersedes its own stale
    actions rather than duplicating them -- so growth is the only trigger it
    needs, and a terminal campaign still runs it once on the way out.
    """
    recorded = (getattr(state, "plan", None) or {}).get(
        "follow_up_derived")
    if recorded is None:
        return True
    if recorded is True or recorded is False:
        # The legacy boolean shape: re-run once so the count is established.
        return False
    try:
        recorded_anchors = int(recorded)
    except (TypeError, ValueError):
        return False
    return _anchored_observation_count(state) > recorded_anchors


def _verified_ledger_events(root: Path, *, campaign_id: str = ""
                            ) -> List[Dict[str, Any]]:
    """Replay only the issued campaign's contiguous, genesis-bound ledger."""
    from agent.campaign_manager import CampaignLedger
    events: List[Dict[str, Any]] = []
    base = Path(root) / "campaign_manager"
    if not base.is_dir():
        return events
    expected = str(campaign_id or "")
    if not expected:
        try:
            issued = json.loads((Path(root) / "issued_context.json")
                                .read_text(encoding="utf-8"))
            expected = str(issued.get("campaign_id", ""))
        except (OSError, ValueError):
            expected = ""
    directories = [directory for directory in sorted(base.iterdir())
                   if directory.is_dir()
                   and (directory / "events.jsonl").is_file()]
    if not expected and len(directories) == 1:
        expected = directories[0].name
    if not expected:
        return events
    for directory in directories:
        if directory.name != expected:
            continue
        try:
            ledger = CampaignLedger(base, directory.name)
            replayed = ledger.replay()
            record_path = directory / "record.json"
            if not record_path.is_file():
                continue
            from agent.campaign_manager import CampaignRegistry
            record = CampaignRegistry(base).load(directory.name)
            if record.campaign_id != directory.name or \
                    record.campaign_fingerprint != str(
                        json.loads(record_path.read_text(
                            encoding="utf-8")).get("campaign_fingerprint", "")):
                continue
            if not replayed or replayed[0].kind != "created":
                continue
            expected_genesis = ledger._genesis_digest(
                record.campaign_fingerprint)
            if replayed[0].prev_digest != expected_genesis:
                continue
        except Exception:
            # A malformed, foreign or tampered chain is not recovery evidence.
            continue
        events.extend({"kind": event.kind, "detail": dict(event.detail),
                       "recorded_epoch": int(event.recorded_epoch),
                       "fingerprint": event.fingerprint,
                       "campaign_id": directory.name}
                      for event in replayed)
    return events


def _root_auth_id(root: Path) -> str:
    """The authorization id this prepared root's issuance names.

    The ledger's ``executing`` event does not carry it, so the idempotence
    guard reads the durable issuance record.  An absent or unreadable
    record yields "" and the guard falls back to its target_url match.
    """
    try:
        issued = json.loads((Path(str(root or "")) / "issued_context.json")
                            .read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(issued, dict):
        return ""
    return str(issued.get("auth_id", "") or "")


def _retained_response_observation(root: Path, *, target: str
                                     ) -> Optional[Dict[str, Any]]:
    """The durable derived facts an execution retained for one target.

    The execution path writes ``response_observations/<digest>.json``
    under its prepared root: only derived facts, never a raw body, and
    never credential material.  This returns those facts for the target
    the ledger's ``executing`` event names, or ``None`` when no such
    record exists (an execution that retained nothing is honestly
    inconclusive, not fabricated).

    The returned mapping carries the provenance that makes the absorbed
    record admissible: authorization id, mission id, digest and status.
    """
    clean = Path(str(root or "")) / "response_observations"
    if not clean.is_dir() or not target:
        return None
    # The prepared dossier carries the opaque credential-reference NAME for
    # this exact root, never its material.  Recovery must preserve it or a
    # credentialed candidate's reproduction recipe is incomplete.
    credential_reference = ""
    prepared = {}
    try:
        prepared = json.loads(
            (Path(str(root or "")) / "prepared_campaign.json").read_text(
                encoding="utf-8"))
        credential_reference = str(
            (prepared.get("dossier", {}).get("capability", {}) or {})
            .get("credential_reference", "") or "")
    except (OSError, ValueError):
        pass
    from agent.response_observation import load_response_observations
    for record in load_response_observations(Path(str(root or ""))):
        if str(record.get("target_url", "")) != target:
            continue
        if not prepared or \
                str(record.get("program_id", "")) != str(
                    prepared.get("program_id", "")) or \
                str(record.get("capability_id", "")) != str(
                    prepared.get("capability_id", "")) or \
                target != str(prepared.get("target_url", "")):
            return None
        try:
            issued = json.loads((Path(str(root or "")) /
                                 "issued_context.json").read_text(
                                     encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if str(record.get("authorization_id", "")) != str(
                issued.get("auth_id", "")) or \
                str(issued.get("target_url", "")) != target:
            return None
        def _family_matches(item: Mapping[str, Any]) -> bool:
            return (
                str(item.get("program_id", "")) == str(
                    prepared.get("program_id", ""))
                and str(item.get("asset", "")) == str(
                    prepared.get("hostname", ""))
                and str(item.get("capability_id", "")) == str(
                    prepared.get("capability_id", ""))
                and str(item.get("request_id", "")) == str(
                    record.get("request_id", ""))
                and str(item.get("mission_id", "")) == str(
                    record.get("mission_id", ""))
                and str(item.get("authorization_id", "")) == str(
                    issued.get("auth_id", ""))
                and str(item.get("operation_fingerprint", "")) == str(
                    prepared.get("operation_identity", ""))
                and str(item.get("target_url_digest", "")) == hashlib.sha256(
                    target.encode("utf-8")).hexdigest())

        family_evidence = None
        if str(prepared.get("research_stage", "")) == "stage_a":
            from agent.multi_class_research import load_family_evidence
            family_evidence = next(({
                "record": str(item.get("record", "")),
                "evidence_id": str(item.get("evidence_id", "")),
                "evidence_digest": str(item.get("evidence_digest", "")),
                "target_url_digest": str(item.get("target_url_digest", "")),
                "program_id": str(item.get("program_id", "")),
                "asset": str(item.get("asset", "")),
                "capability_id": str(item.get("capability_id", "")),
                "target_url": str(item.get("target_url", "")),
                "families": [str(r.get("family", ""))
                             for r in item.get("results") or ()],
                "results": [dict(r) for r in item.get("results") or ()],
                "depends_on": [str(v) for v in
                               item.get("depends_on") or ()],
                "behavior_class": str(item.get("behavior_class", "")),
                "analysis_revision": int(item.get(
                    "analysis_revision", 0) or 0),
                "supersedes_digest": str(item.get("supersedes_digest", "")),
            } for item in load_family_evidence(Path(str(root or "")))
                if _family_matches(item)), None)
        return {
            "authorization_id": str(record.get("authorization_id", "")),
            "credential_reference": credential_reference,
            "mission_id": str(record.get("mission_id", "")),
            "observation_digest": str(record.get("observation_digest",
                                                  "")),
            "body_digest": str(record.get("body_digest", "")),
            "normalized_body_digest": str(record.get(
                "normalized_body_digest", "")),
            "target_url": str(record.get("target_url", "")),
            "status_code": int(record.get("status_code", 0) or 0),
            "content_type": str(record.get("content_type", "")),
            "body_length": int(record.get("body_length", 0) or 0),
            "differential_signature": str(record.get(
                "differential_signature", "")),
            "evidence_classification": "recovered_response",
            "runner_status": "recovered_response",
            "supported": False,
            "data_object": str(record.get("capability_id", "")),
            "research_stage": str(prepared.get("research_stage", "")),
            "depends_on": [str(v) for v in
                           prepared.get("evidence_dependencies") or ()],
            "vulnerability_families": [
                str(r.get("family", ""))
                for r in (family_evidence or {}).get("results", ())],
            **({"family_evidence": family_evidence}
               if family_evidence is not None else {}),
        }
    return None


def _looks_like_secret(value: str) -> bool:
    from agent.secret_redaction import SECRET_SHAPED_PREFIXES
    text = str(value or "").strip()
    if not text:
        return False
    return any(text.startswith(prefix)
               for prefix in SECRET_SHAPED_PREFIXES)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _pid_alive(pid: int) -> bool:
    """Is this process id still alive?

    POSIX answers with ``os.kill(pid, 0)``.  Windows does not: every
    ``os.kill`` for a non-existent pid raises ``OSError``, which the naive
    reading treats as "alive", so a crashed worker's lease would never be
    retaken.  On Windows the answer comes from ``OpenProcess`` with the
    ``SYNCHRONIZE`` right, where access-denied means the process exists
    and invalid-parameter means it does not.
    """
    import os

    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            SYNCHRONIZE = 0x00100000
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(SYNCHRONIZE, False, pid)
            if handle:
                kernel32.CloseHandle(handle)
                return True
            # ERROR_ACCESS_DENIED (5) means it exists but may not be opened;
            # anything else (notably ERROR_INVALID_PARAMETER, 87) means it
            # does not exist.
            return ctypes.get_last_error() == 5
        except Exception:
            # A failure to ask is not proof the process is dead.
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    return True
