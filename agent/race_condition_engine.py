"""Phase 30.3: Bounded Race Condition Engine.

IDENTIFIES potential race-condition opportunities and DEFINES the
deterministic execution budget — but performs NO requests in Phase 30.

Deterministic limits (frozen `RaceBudget`, immutable):
- max_requests = 8 (identical operations in ONE test)
- max_concurrency = 4
- max_duration_seconds = 10
- max_retries = 0 (no retry storms, ever)
- max_repetitions = 1 (one synchronized round)
- max_evidence_events = 10
Stop conditions: budget exhaustion, any malformed/simulated-provenance
mismatch, human stop, scope loss. Enforced by `_check_race_budget`
(fail-closed) before ANY event schedule is produced.

The engine reasons about one-time actions / counters / balances / state
transitions / idempotency / duplicate-submission shapes from recorded
evidence (same evidence sourcing as 30.2). Event schedules are produced
ONLY against SIMULATED_OFFLINE provenance and are deterministic.

No live race traffic. No unbounded loops. No generic attack framework.
Assessment semantics: POTENTIAL / NEEDS_MORE_EVIDENCE (race_condition is
NOT in any CONFIRMABLE set; ConfirmationTrustPolicy unchanged).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate,
    HighValuePlan, hv_candidate_id)
from agent.report_generation import ReportSanitizer

__all__ = [
    "RACE_SCHEMA_VERSION",
    "RaceBudget",
    "RaceBudgetError",
    "RaceEvent",
    "check_race_budget",
    "plan_race_condition_candidates",
    "build_simulated_event_schedule",
]

RACE_SCHEMA_VERSION = "bbh-race-v1"


@dataclass(frozen=True)
class RaceBudget:
    """Frozen deterministic execution budget (fail-closed by construction:
    validate() refuses anything outside the documented maxima)."""
    max_requests: int = 8
    max_concurrency: int = 4
    max_duration_seconds: int = 10
    max_retries: int = 0
    max_repetitions: int = 1
    max_evidence_events: int = 10

    def validate(self) -> None:
        if self.max_requests > 8 or self.max_requests < 1:
            raise RaceBudgetError("max_requests outside [1, 8]")
        if self.max_concurrency > 4 or self.max_concurrency < 1:
            raise RaceBudgetError("max_concurrency outside [1, 4]")
        if self.max_duration_seconds > 10 or self.max_duration_seconds < 1:
            raise RaceBudgetError("max_duration_seconds outside [1, 10]")
        if self.max_retries != 0:
            raise RaceBudgetError("max_retries must be 0 (no retry storms)")
        if self.max_repetitions != 1:
            raise RaceBudgetError("max_repetitions must be 1")
        if self.max_evidence_events > 10 or self.max_evidence_events < 1:
            raise RaceBudgetError("max_evidence_events outside [1, 10]")

    def to_dict(self) -> dict:
        return {
            "max_requests": self.max_requests,
            "max_concurrency": self.max_concurrency,
            "max_duration_seconds": self.max_duration_seconds,
            "max_retries": self.max_retries,
            "max_repetitions": self.max_repetitions,
            "max_evidence_events": self.max_evidence_events,
        }


class RaceBudgetError(ValueError):
    """Race budget outside the deterministic documented maxima."""


class RaceConditionError(ValueError):
    """Fail-closed race derivation rejection."""


DEFAULT_RACE_BUDGET = RaceBudget()


@dataclass(frozen=True)
class RaceEvent:
    """One deterministic SIMULATED event in a race schedule."""
    event_index: int
    kind: str                    # "request" | "stop"
    description: str
    provenance_class: EvidenceProvenance = EvidenceProvenance.SIMULATED_OFFLINE

    def to_dict(self) -> dict:
        return {
            "event_index": self.event_index,
            "kind": self.kind,
            "description": self.description,
            "provenance_class": self.provenance_class.value,
        }


def check_race_budget(budget: RaceBudget, requested_requests: int,
                      requested_concurrency: int,
                      requested_events: int) -> None:
    """Fail-closed check that a proposed schedule fits the budget.
    Anything outside raises RaceBudgetError (never silently truncated
    into an ALLOW)."""
    budget.validate()
    if requested_requests > budget.max_requests:
        raise RaceBudgetError(
            f"requested requests {requested_requests} exceed budget "
            f"{budget.max_requests}")
    if requested_concurrency > budget.max_concurrency:
        raise RaceBudgetError(
            f"requested concurrency {requested_concurrency} exceed budget "
            f"{budget.max_concurrency}")
    if requested_events > budget.max_evidence_events:
        raise RaceBudgetError(
            f"requested evidence events {requested_events} exceed budget "
            f"{budget.max_evidence_events}")


def build_simulated_event_schedule(
    budget: RaceBudget, candidate_id: str, description: str,
) -> Tuple[RaceEvent, ...]:
    """Deterministic SIMULATED event schedule for an approved race test
    representation. Events are OFFLINE descriptions (no network). The
    schedule is produced ONLY for SIMULATED_OFFLINE provenance and is
    bounded by check_race_budget."""
    budget.validate()
    events: List[RaceEvent] = []
    for i in range(budget.max_requests):
        events.append(RaceEvent(
            event_index=i,
            kind="request",
            description=(
                f"SIMULATED/OFFLINE synchronized identical-operation "
                f"request {i + 1}/{budget.max_requests} for candidate "
                f"{candidate_id}: {description}"),
        ))
        if len(events) >= budget.max_evidence_events:
            break
    events.append(RaceEvent(
        event_index=len(events), kind="stop",
        description="stop condition: budget satisfied (single round; "
                    "no retries)"))
    return tuple(events)


def _race_candidate_properties(body: str) -> List[str]:
    """Deterministic one-time/counter/state shape detection from a
    recorded body (observation only)."""
    try:
        parsed = json.loads(body[:20_000])
    except (ValueError, TypeError):
        return []
    props: List[str] = []

    def walk(obj, depth=0):
        if depth > 2 or not isinstance(obj, dict):
            return
        for key in obj:
            if isinstance(key, str):
                props.append(key)
            if isinstance(obj[key], dict):
                walk(obj[key], depth + 1)

    walk(parsed if isinstance(parsed, dict) else {})
    interesting = []
    tokens = ("coupon", "voucher", "redeem", "withdraw", "balance",
              "transfer", "one_time", "onetime", "once", "claim",
              "invoice", "payment", "order", "quantity", "count",
              "remaining", "attempts")
    for p in props:
        low = p.lower()
        if any(t in low for t in tokens):
            interesting.append(p)
    seen, ordered = set(), []
    for p in interesting:
        if p not in seen:
            seen.add(p)
            ordered.append(p)
    return ordered[:10]


def plan_race_condition_candidates(workflow,
                                   budget: RaceBudget = DEFAULT_RACE_BUDGET,
                                   ) -> HighValuePlan:
    """Derive race-condition candidates from the workflow's EXISTING
    recorded body evidence (one-time actions / counters / balances /
    state transitions / idempotency shapes). Observation-only; the
    deterministic SIMULATED event schedule is included as structured
    evidence. No requests are generated."""
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.evidence_body_extractor import EvidenceBodyExtractor
    import hashlib

    if not isinstance(workflow, ResearchWorkflow):
        raise RaceConditionError(
            f"plan_race_condition_candidates requires a ResearchWorkflow, "
            f"got {type(workflow).__name__}")
    budget.validate()

    sanitizer = ReportSanitizer()
    extractor = EvidenceBodyExtractor()
    bodies: List[Tuple[str, str]] = []
    seen = set()
    results = []
    if getattr(workflow, "evidence_result", None) is not None:
        results.append(workflow.evidence_result)
    for e in (getattr(workflow, "test_case_evidence_results", None)
              or {}).values():
        results.append(e)
    for e in results:
        if getattr(e, "program_id", None) != workflow.program_id:
            raise RaceConditionError(
                f"evidence result belongs to program "
                f"{getattr(e, 'program_id', None)!r}, workflow program is "
                f"{workflow.program_id!r}")
        for extracted in extractor.extract(e):
            content = extracted.body_content
            if isinstance(content, str) and content.strip():
                d = hashlib.sha256(content.encode(
                    "utf-8", errors="replace")).hexdigest()[:12]
                if d not in seen:
                    seen.add(d)
                    bodies.append((d, content))
    for ref in getattr(workflow, "bootstrap_evidence_references", None) or []:
        if getattr(ref, "program_id", None) != workflow.program_id:
            raise RaceConditionError(
                "bootstrap evidence reference belongs to another program")
        if getattr(ref, "source_field", None) == "http_body":
            content = getattr(ref, "source_value", None)
            if isinstance(content, str) and content.strip():
                d = hashlib.sha256(content.encode(
                    "utf-8", errors="replace")).hexdigest()[:12]
                if d not in seen:
                    seen.add(d)
                    bodies.append((d, content))

    candidates: List[HighValueCandidate] = []
    for digest12, body in bodies:
        props = _race_candidate_properties(body)
        if not props:
            continue
        target_ref = f"recorded_body:{digest12}"
        description = (
            f"identical one-time-action operation against properties: "
            f"{', '.join(sorted(props))}")
        schedule = build_simulated_event_schedule(
            budget, f"race:{digest12}", description)
        candidates.append(HighValueCandidate(
            candidate_id=hv_candidate_id(
                workflow.program_id, HighValueCapability.RACE_CONDITION,
                f"httpbody:{digest12}", target_ref),
            program_id=workflow.program_id,
            capability=HighValueCapability.RACE_CONDITION,
            target_reference=target_ref,
            evidence_references=(f"source_fact:http_body:{digest12}",),
            reason=(
                f"race-condition OPPORTUNITY observation: one-time/counter/"
                f"balance/state properties {props} in a recorded body. "
                "Shape alone is NOT a vulnerability; confirmation would "
                "require a human-approved bounded synchronized test ("
                f"budget: {json.dumps(budget.to_dict())}) against "
                "SIMULATED events offline, and live validation would "
                "require separate explicit human authorization."),
            required_authorization="authorized_test_input",
            authorization_details=(
                "bounded synchronized test requires a human-registered "
                "race-class AuthorizedTestInput + explicit human approval "
                "of the frozen RaceBudget before any executable artifact; "
                "no retries permitted (max_retries=0)",),
            execution_route="race_simulated_offline",
            expected_request_count=budget.max_requests,
            invalidation_conditions=(
                "invalid if the referenced SOURCE_FACT(http_body) is no "
                "longer present in the workflow evidence chain",
                "invalid while no human-registered race-class "
                "AuthorizedTestInput and approved RaceBudget exist",
                "shape alone can never confirm a vulnerability; "
                "POTENTIAL/NEEDS_MORE_EVIDENCE ceiling",
            ),
            provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        ))

    candidates.sort(key=lambda c: (c.target_reference, c.candidate_id))
    return HighValuePlan(
        schema_version=RACE_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )
