"""Bounded campaign lifecycle coordinator (operator-runbook task, parts 9-18).

This module gives the campaign engine *work* autonomy and no *authority*
whatsoever.  It composes the existing campaign machinery rather than
duplicating it:

* target discovery and selection delegate to
  :mod:`agent.campaign_target_selection` (new, pure, offline);
* campaign planning delegates to :mod:`agent.research_campaign_planning`;
* capability/requirement materialization delegates to
  :mod:`agent.authorized_operation_capabilities`;
* evidence retention delegates to :mod:`agent.live_evidence_retention`;
* post-execution analysis delegates to :mod:`agent.research_loop_boundary`;
* re-planning delegates to the existing replan paths;
* **execution delegates to the Phase 31 ``LiveValidationRunner``** — there is
  no second executor here, no HTTP client, no crawler, no subprocess and no
  alternate transport.  The coordinator never imports a network primitive.

Authority rules enforced structurally:

* The coordinator NEVER imports the envelope issuance functions.  An envelope
  is *received* at LEVEL 4 and validated; it is never created, widened, or
  re-budgeted here.  A missing envelope means execution refuses.
* Approval is never minted.  ``request_missing_approval`` *prepares* the exact
  approval packet and leaves the decision to the human gate.
* Authorization is never minted.  ``request_missing_authorization`` *prepares*
  the exact authorization requirement the capability contract pins; satisfying
  it is an independent human act.
* Budget is persisted BEFORE execution and the existing one-shot execution
  ledger prevents a restart from repeating a consumed operation.

Every lifecycle step is deterministic and restartable: a persisted
:class:`CampaignSession` is replayable in a fresh interpreter, and a crash
cannot erase consumed budget because the session is rewritten atomically
before any request is issued.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from json import JSONDecodeError
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.authorized_operation_capabilities import (
    CAPABILITY_INDEX, OperationEvidenceRequirement, requirement_for_semantic_type,
)
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError, EnvelopeOperationRequest,
    EnvelopeRefusal, validate_campaign_envelope,
)
from agent.campaign_target_selection import (
    RetainedEvidenceSummary, TargetDiscovery, TargetSelectionDecision,
    discover_campaign_targets, inspect_retained_evidence, select_campaign_target,
)
from agent.live_evidence_retention import RETENTION_SCHEMA_VERSION, RetentionStatus
from agent.observed_links import ObservedLinkSet, ObservedLinkStore
from agent.research_campaign_planning import ResearchCampaignPlan

CAMPAIGN_SESSION_SCHEMA = "bbh-campaign-session-v1"
CAMPAIGN_SESSION_POLICY = "bounded-campaign-lifecycle-v1"

#: The schema of an evidence reference appended to a campaign session.
EVIDENCE_REFERENCE_SCHEMA = "bbh-campaign-evidence-reference-v1"


class EvidenceRetentionError(ValueError):
    """One auditable refusal reason for every evidence-retention attempt.

    Refusing is the only effect: a rejected outcome never touches the session,
    so the campaign cannot be left in a state where a request appears to have
    produced trusted evidence when it did not.
    """

#: The first semantic capability objective (operator-runbook task part 14).
FIRST_CAMPAIGN_OBJECTIVE = "duplicate_parameter_semantics"
FIRST_CAMPAIGN_CAPABILITY = "controlled_duplicate_parameter_observation"


# ---------------------------------------------------------------------------
# Autonomy levels (task part 9)
# ---------------------------------------------------------------------------


class CampaignAutonomyLevel(str, Enum):
    """The six explicit autonomy levels.  LEVEL 5 is never grantable."""

    OBSERVE = "level_0_observe"
    RESEARCH = "level_1_research"
    PLAN = "level_2_plan"
    APPROVAL_READY = "level_3_approval_ready"
    PRE_AUTHORIZED_CONTROLLED_EXECUTION = "level_4_pre_authorized_controlled_execution"
    FORBIDDEN = "level_5_forbidden"


_PERMITTED_ACTIONS: Dict[CampaignAutonomyLevel, frozenset] = {
    CampaignAutonomyLevel.OBSERVE: frozenset({
        "inspect_state", "inspect_programs", "inspect_scope",
    }),
    CampaignAutonomyLevel.RESEARCH: frozenset({
        "inspect_state", "inspect_programs", "inspect_scope",
        "discover_targets", "inspect_evidence", "analyze_result",
    }),
    CampaignAutonomyLevel.PLAN: frozenset({
        "inspect_state", "inspect_programs", "inspect_scope",
        "discover_targets", "inspect_evidence", "analyze_result",
        "rank_targets", "select_target", "build_plan",
    }),
    CampaignAutonomyLevel.APPROVAL_READY: frozenset({
        "inspect_state", "inspect_programs", "inspect_scope",
        "discover_targets", "inspect_evidence", "analyze_result",
        "rank_targets", "select_target", "build_plan",
        "prepare_approval_request", "prepare_authorization_requirement",
        "validate_envelope",
    }),
    CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION: frozenset({
        "inspect_state", "inspect_programs", "inspect_scope",
        "discover_targets", "inspect_evidence", "analyze_result",
        "rank_targets", "select_target", "build_plan",
        "prepare_approval_request", "prepare_authorization_requirement",
        "validate_envelope", "retain_evidence", "replan",
        "execute_authorized_operation", "close_campaign",
    }),
    CampaignAutonomyLevel.FORBIDDEN: frozenset(),
}


class AutonomyViolation(ValueError):
    """An action was attempted outside its permitted autonomy level."""

    def __init__(self, level: CampaignAutonomyLevel, action: str) -> None:
        super().__init__("autonomy level %s does not permit %s" % (level.value, action))
        self.level = level
        self.action = action


def permitted_actions(level: CampaignAutonomyLevel) -> frozenset:
    """The exact set of actions a level grants.  LEVEL 5 grants nothing."""
    if not isinstance(level, CampaignAutonomyLevel):
        raise AutonomyViolation(CampaignAutonomyLevel.FORBIDDEN, "unknown level")
    return _PERMITTED_ACTIONS.get(level, frozenset())


def assert_permitted(level: CampaignAutonomyLevel, action: str) -> None:
    """Fail closed when *action* is not granted by *level*."""
    if action not in permitted_actions(level):
        raise AutonomyViolation(level, action)


def level_requires_envelope(level: CampaignAutonomyLevel) -> bool:
    """LEVEL 4 may only be entered with a validated envelope in hand."""
    return level is CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION


# ---------------------------------------------------------------------------
# Persisted campaign session (task part 18)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CampaignSession:
    """One restartable campaign: every fact needed to resume or audit it.

    Consumed budget is persisted here and advanced BEFORE any request, so a
    crash between the write and the request can never silently refund budget,
    and the one-shot execution ledger independently refuses a repeat.
    """

    campaign_id: str
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    autonomy_level: str
    objective: str
    capability_id: str
    envelope_id: str
    envelope: Optional[Mapping[str, object]]
    target_candidates: Tuple[Mapping[str, object], ...]
    selection: Optional[Mapping[str, object]]
    approval_request: Optional[Mapping[str, object]]
    authorization_requirement: Optional[Mapping[str, object]]
    max_total_requests: int
    requests_consumed: int
    evidence: Tuple[Mapping[str, object], ...]
    semantic_artifacts: Tuple[Mapping[str, object], ...]
    research_requirements: Tuple[str, ...]
    stop_reason: str
    created_epoch: int
    updated_epoch: int
    replay_token: str

    def to_dict(self) -> dict:
        return {
            "schema_version": CAMPAIGN_SESSION_SCHEMA,
            "policy_version": CAMPAIGN_SESSION_POLICY,
            "campaign_id": self.campaign_id,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "autonomy_level": self.autonomy_level,
            "objective": self.objective,
            "capability_id": self.capability_id,
            "envelope_id": self.envelope_id,
            "envelope": dict(self.envelope) if self.envelope else None,
            "target_candidates": [dict(c) for c in self.target_candidates],
            "selection": dict(self.selection) if self.selection else None,
            "approval_request": dict(self.approval_request)
                if self.approval_request else None,
            "authorization_requirement": dict(self.authorization_requirement)
                if self.authorization_requirement else None,
            "max_total_requests": self.max_total_requests,
            "requests_consumed": self.requests_consumed,
            "evidence": [dict(e) for e in self.evidence],
            "semantic_artifacts": [dict(a) for a in self.semantic_artifacts],
            "research_requirements": list(self.research_requirements),
            "stop_reason": self.stop_reason,
            "created_epoch": self.created_epoch,
            "updated_epoch": self.updated_epoch,
            "replay_token": self.replay_token,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "CampaignSession":
        if str(payload.get("schema_version", "")) != CAMPAIGN_SESSION_SCHEMA:
            raise ValueError("campaign session schema mismatch")
        try:
            return cls(
                campaign_id=str(payload["campaign_id"]),
                program_id=str(payload["program_id"]),
                scope_fingerprint=str(payload["scope_fingerprint"]),
                snapshot_id=str(payload["snapshot_id"]),
                autonomy_level=str(payload["autonomy_level"]),
                objective=str(payload["objective"]),
                capability_id=str(payload["capability_id"]),
                envelope_id=str(payload["envelope_id"]),
                envelope=payload.get("envelope"),
                target_candidates=tuple(payload.get("target_candidates", ())),
                selection=payload.get("selection"),
                approval_request=payload.get("approval_request"),
                authorization_requirement=payload.get("authorization_requirement"),
                max_total_requests=int(payload["max_total_requests"]),
                requests_consumed=int(payload["requests_consumed"]),
                evidence=tuple(payload.get("evidence", ())),
                semantic_artifacts=tuple(payload.get("semantic_artifacts", ())),
                research_requirements=tuple(payload.get("research_requirements", ())),
                stop_reason=str(payload.get("stop_reason", "")),
                created_epoch=int(payload["created_epoch"]),
                updated_epoch=int(payload["updated_epoch"]),
                replay_token=str(payload.get("replay_token", "")),
            )
        except KeyError as exc:
            raise ValueError("campaign session missing field: " + str(exc)) from exc
        except (TypeError, ValueError) as exc:
            raise ValueError("campaign session malformed: " + str(exc)) from exc

    def replay_fingerprint(self) -> str:
        """Content digest of the session, for fresh-process replay checks.

        Excludes the token itself, otherwise the digest would be a fixpoint
        and no later tamper could ever be detected.
        """

        material = {k: v for k, v in self.to_dict().items() if k != "replay_token"}
        return "sess-" + sha256(
            json.dumps(material, sort_keys=True,
                       separators=(",", ":")).encode()).hexdigest()[:16]

    def __post_init__(self) -> None:
        if not self.replay_token:
            object.__setattr__(self, "replay_token", self.replay_fingerprint())
        elif self.replay_token != self.replay_fingerprint():
            # A session whose stored token no longer matches its material was
            # altered after it was written; that is a tamper, not a refresh.
            raise ValueError("campaign session replay token does not match its "
                             "material")


class CampaignSessionStore:
    """Atomic, append-by-replace persistence for exactly one campaign session."""

    def __init__(self, campaigns_dir: str | Path) -> None:
        self._root = Path(campaigns_dir)

    def path_for(self, campaign_id: str) -> Path:
        if not campaign_id or "/" in campaign_id or "\\" in campaign_id:
            raise ValueError("malformed campaign id")
        return self._root / (campaign_id + ".json")

    def save(self, session: CampaignSession) -> Path:

        import os
        import tempfile
        target = self.path_for(session.campaign_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(session.to_dict(), sort_keys=True,
                             separators=(",", ":")).encode()
        handle, tmp_name = tempfile.mkstemp(dir=str(target.parent),
                                            prefix=".campaign-")
        try:
            with os.fdopen(handle, "wb") as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp_name, target)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return target

    def load(self, campaign_id: str) -> Optional[CampaignSession]:
        path = self.path_for(campaign_id)
        if not path.is_file():
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, JSONDecodeError):
            # A corrupt session is not silently recoverable: refuse and let
            # the operator decide, rather than guessing at consumed budget.
            raise ValueError("campaign session is unreadable: " + str(path))
        return CampaignSession.from_dict(payload)


# ---------------------------------------------------------------------------
# The coordinator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CampaignReadinessDecision:
    """One of the six allowed final states, with the evidence for it."""

    final_state: str
    autonomy_level: str
    envelope_exists: bool
    target_selected: bool
    approval_prepared: bool
    authorization_prepared: bool
    requests_executed: int
    reason: str
    next_operator_action: str

    def to_dict(self) -> dict:
        return {key: getattr(self, key) for key in (
            "final_state", "autonomy_level", "envelope_exists", "target_selected",
            "approval_prepared", "authorization_prepared", "requests_executed",
            "reason", "next_operator_action")}


def _evidence_reference(outcome: Any,
                        recorded_epoch: int) -> Mapping[str, object]:
    """Normalise and fail-closed-validate ONE retention outcome.

    Accepts a ``RetentionOutcome`` or its ``to_dict()`` form and returns the
    session-level evidence reference derived from it.  Every field the
    reference carries is read straight out of the outcome; nothing here is
    derived from the request count, the envelope or any other campaign state,
    so this function cannot manufacture evidence from request metadata.
    """
    if outcome is None:
        raise EvidenceRetentionError("a retention outcome is required")
    payload = outcome.to_dict() if hasattr(outcome, "to_dict") else outcome
    if not isinstance(payload, Mapping):
        raise EvidenceRetentionError(
            "a retention outcome is a RetentionOutcome or its dict form, "
            "not %s" % type(outcome).__name__)
    try:
        status = str(payload["status"])
        program_id = str(payload["program_id"])
        scope_fingerprint = str(payload["scope_fingerprint"])
        mission_id = str(payload["mission_id"])
        authorization_id = str(payload["authorization_id"])
        source_result_id = str(payload["source_result_id"])
        source_result_digest = str(payload["source_result_digest"])
        observation_count = int(payload["observation_count"])
        persisted_path = payload.get("persisted_path")
        rationale = str(payload.get("rationale", ""))
        source_schema = str(payload.get("schema_version", ""))
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise EvidenceRetentionError(
            "malformed retention outcome: " + str(exc)) from exc
    if status != RetentionStatus.RETAINED.value:
        raise EvidenceRetentionError(
            "only a retained outcome may be recorded; outcome status %r is "
            "not trusted evidence, and a request that produced none must not "
            "be presented as though it did" % status)
    for name, value in (("program_id", program_id),
                        ("scope_fingerprint", scope_fingerprint),
                        ("mission_id", mission_id),
                        ("authorization_id", authorization_id),
                        ("source_result_id", source_result_id),
                        ("source_result_digest", source_result_digest)):
        if not value.strip():
            raise EvidenceRetentionError("retention outcome " + name +
                                         " is required")
    if not isinstance(persisted_path, str) or not persisted_path.strip():
        raise EvidenceRetentionError(
            "a retained outcome must name the record it persisted")
    if observation_count < 0:
        raise EvidenceRetentionError("negative observation count")
    if source_schema != RETENTION_SCHEMA_VERSION:
        raise EvidenceRetentionError(
            "retention outcome schema %r is not recognised" % source_schema)
    return {
        "schema_version": EVIDENCE_REFERENCE_SCHEMA,
        "reference_kind": "retained_observed_link_set",
        "source_schema_version": source_schema,
        "status": status,
        "rationale": rationale,
        "program_id": program_id,
        "scope_fingerprint": scope_fingerprint,
        "mission_id": mission_id,
        "authorization_id": authorization_id,
        "source_result_id": source_result_id,
        "source_result_digest": source_result_digest,
        "observation_count": observation_count,
        "persisted_path": persisted_path,
        "recorded_epoch": recorded_epoch,
    }


class BoundedCampaignCoordinator:
    """One bounded campaign's lifecycle, composed from existing components.

    Constructed with the read-only facts it may inspect.  An envelope is
    supplied separately (or not at all); the coordinator never mints one.
    """

    def __init__(self, *, programs_dir: str | Path,
                 observed_links_dir: str | Path,
                 campaigns_dir: str | Path,
                 scope_validator: Any,
                 current_epoch: Callable[[], int] | None = None) -> None:
        self._programs_dir = Path(programs_dir)
        self._observed_links_dir = Path(observed_links_dir)
        self._store = CampaignSessionStore(campaigns_dir)
        self._scope_validator = scope_validator
        self._now = current_epoch or _default_epoch
        self._envelope: Optional[CampaignAuthorizationEnvelope] = None
        self._session: Optional[CampaignSession] = None

    # -- LEVEL 0/1: inspection ------------------------------------------

    def inspect_programs(self) -> List[Dict[str, object]]:
        assert_permitted(self._level(), "inspect_programs")
        from state.program_repository import ProgramRepository
        repo = ProgramRepository(self._programs_dir)
        out: List[Dict[str, object]] = []
        for program in repo.list():
            out.append({
                "program_id": program.program_id,
                "name": program.name,
                "platform": program.platform.value if program.platform else "",
                "has_scope": program.scope is not None,
                "in_scope_count": len(program.scope.in_scope)
                if program.scope else 0,
            })
        return out

    def load_program(self, program_id: str):
        from state.program_repository import ProgramRepository
        program = ProgramRepository(self._programs_dir).get(program_id)
        if program is None:
            raise ValueError("program not found: " + program_id)
        return program

    def discover_campaign_targets(self, program_id: str) -> TargetDiscovery:
        """LEVEL 1: enumerate the concrete targets the scope declares."""
        assert_permitted(self._level(), "discover_targets")
        program = self.load_program(program_id)
        return discover_campaign_targets(program, self._scope_validator)

    def inspect_evidence(self, program_id: str) -> RetainedEvidenceSummary:
        """LEVEL 1: replay retained observed-link evidence (read-only)."""
        assert_permitted(self._level(), "inspect_evidence")
        return inspect_retained_evidence(self._observed_links_dir, program_id)

    # -- LEVEL 2: planning ----------------------------------------------

    def start_campaign(self, *, program_id: str, capability_id: str,
                       objective: str,
                       snapshot_id: str = "",
                       operation_identity: str = "") -> CampaignSession:
        """LEVEL 1 -> 2: open a persisted campaign session at PLAN autonomy.

        This is the one transition that raises the engine's own work autonomy.
        It grants no execution authority: the session is created with
        ``execution_authorized`` false everywhere and stays that way until an
        independently issued envelope is received.
        """
        assert_permitted(self._level(), "discover_targets")
        self._require_capability(capability_id)
        discovery = self.discover_campaign_targets(program_id)
        scope_fingerprint = discovery.scope_fingerprint or _zero_fingerprint()
        now = self._now()
        session = CampaignSession(
            campaign_id=_campaign_id(
                program_id, capability_id, scope_fingerprint,
                operation_identity=operation_identity),
            program_id=program_id,
            scope_fingerprint=scope_fingerprint,
            snapshot_id=snapshot_id,
            autonomy_level=CampaignAutonomyLevel.PLAN.value,
            objective=objective,
            capability_id=capability_id,
            envelope_id="",
            envelope=None,
            target_candidates=tuple(t.to_dict() for t in discovery.targets),
            selection=None,
            approval_request=None,
            authorization_requirement=None,
            max_total_requests=0,
            requests_consumed=0,
            evidence=(),
            semantic_artifacts=(),
            research_requirements=tuple(discovery.refusal_summary.keys()),
            stop_reason="",
            created_epoch=now,
            updated_epoch=now,
            replay_token="",
        )
        self._store.save(session)
        self._session = session
        return session

    def resume_campaign(self, campaign_id: str) -> CampaignSession:
        """Replay a persisted session in a fresh process (LEVEL 2+)."""
        session = self._store.load(campaign_id)
        if session is None:
            raise ValueError("campaign session not found: " + campaign_id)
        self._session = session
        if session.envelope:
            self.receive_envelope(
                CampaignAuthorizationEnvelope.from_dict(session.envelope))
        return session

    def select_campaign_target(self, *, program_id: str,
                               capability_id: str,
                               prior_completions: Sequence[str] = (),
                               prior_refusals: Sequence[str] = (),
                               ) -> TargetSelectionDecision:
        """LEVEL 2/4: deterministic selection inside the envelope, if any."""
        assert_permitted(self._level(), "select_target")
        discovery = self.discover_campaign_targets(program_id)
        evidence = self.inspect_evidence(program_id)
        if self._envelope is None:
            # Without an envelope there is nothing to select *for*: ranking is
            # still produced (LEVEL 2 work autonomy) but no target is chosen.
            from agent.campaign_target_selection import rank_campaign_targets
            ranked = rank_campaign_targets(
                discovery, evidence, capability_id=capability_id,
                prior_completions=prior_completions, prior_refusals=prior_refusals)
            decision = TargetSelectionDecision(
                selection_id="sel-no-envelope",
                program_id=program_id, capability_id=capability_id,
                selection_rule="deterministic_criteria_ranking",
                candidates=tuple(ranked), rejected=(), selected=None,
                envelope_id="",
                stopping_conditions=("no_authorization_envelope",))
        else:
            decision = select_campaign_target(
                self._envelope, discovery, evidence, capability_id=capability_id,
                prior_completions=prior_completions, prior_refusals=prior_refusals,
                current_epoch=self._now(), scope_validator=self._scope_validator)
        if self._session is not None and self._session.program_id == program_id:
            self._persist(self._session, selection=decision.to_dict())
        return decision

    def build_campaign_plan(self, *, program_id: str,
                            capability_id: str) -> Mapping[str, object]:
        """LEVEL 2: build the offline campaign plan (never authorizes).

        Delegates to the existing :mod:`agent.research_campaign_planning`
        builders; the returned plan carries ``execution_authorized = False`` as
        a structural constant.
        """
        assert_permitted(self._level(), "build_plan")
        capability = self._require_capability(capability_id)
        discovery = self.discover_campaign_targets(program_id)
        # A plan with no opportunities is a valid, honest empty plan; it is
        # never padded with an invented target.
        opportunities: Tuple = ()
        try:
            from agent.research_campaign_planning import build_campaign
            plan = build_campaign(program_id, opportunities)
            payload = plan.to_dict()
        except Exception as exc:  # pragma: no cover - defensive
            raise ValueError("campaign plan construction refused: " + str(exc)) from exc
        payload["capability_id"] = capability_id
        payload["capability_contract_fingerprint"] = capability.contract_fingerprint()
        payload["discovery_id"] = discovery.discovery_id
        payload["target_count"] = len(discovery.targets)
        payload["execution_authorized"] = False
        if self._session is not None and self._session.program_id == program_id:
            self._persist(self._session, research_requirements=tuple(
                sorted(set(self._session.research_requirements)
                       | {capability_id, "capability_contract_pinned"})))
        return payload

    # -- LEVEL 3: exact approval and authorization requests --------------

    def request_missing_approval(self, *, program_id: str, capability_id: str,
                                 target_url: str
                                 ) -> Mapping[str, object]:
        """LEVEL 3: prepare the exact approval request.  Records NO decision.

        The capability contract pins ``approval_requirements`` verbatim; this
        function surfaces them alongside the operation facts so the operator
        can decide.  Approval is a separate human act and is never inferred.
        """
        assert_permitted(self._level(), "prepare_approval_request")
        capability = self._require_capability(capability_id)
        payload = {
            "schema_version": "bbh-campaign-approval-request-v1",
            "program_id": program_id,
            "capability_id": capability_id,
            "target_url": target_url,
            "operation_class": capability.operation_class.value,
            "methods": list(capability.methods),
            "max_requests": capability.max_requests,
            "credential_policy": capability.credential_policy.value,
            "redirect_policy": capability.redirect_policy.value,
            "approval_requirements": list(capability.approval_requirements),
            "approval_recorded": False,
            "execution_authorized": False,
        }
        if self._session is not None and self._session.program_id == program_id:
            self._persist(self._session, approval_request=dict(payload))
        return payload

    def request_missing_authorization(self, *, program_id: str, capability_id: str,
                                      target_url: str, anchored_pattern: str
                                      ) -> Mapping[str, object]:
        """LEVEL 3: prepare the exact authorization requirement.  Mints nothing.

        Returns the capability's ``authorization_requirements`` and the exact
        scope pinning an independent authorization would have to satisfy.
        Satisfying them is a human act outside this engine.
        """
        assert_permitted(self._level(), "prepare_authorization_requirement")
        capability = self._require_capability(capability_id)
        requirement = requirement_for_semantic_type(
            capability.establishes[0], anchored_pattern)
        payload = {
            "schema_version": "bbh-campaign-authorization-request-v1",
            "program_id": program_id,
            "capability_id": capability_id,
            "target_url": target_url,
            "operation_class": capability.operation_class.value,
            "authorization_requirements": list(capability.authorization_requirements),
            "scope_pinning": "hostname, allowed paths, ports and methods must be "
                             "pinned to the exact scope fingerprint of the "
                             "authorized program",
            "expiration_required": True,
            "human_approval_required_before_authorization": True,
            "authorization_recorded": False,
            "execution_authorized": False,
        }
        if requirement is not None:
            payload["evidence_requirement_id"] = requirement.requirement_id
            payload["evidence_contract"] = list(requirement.evidence_contract)
            payload["fail_closed_conditions"] = list(
                requirement.fail_closed_conditions)
            payload["forbidden"] = list(requirement.forbidden)
        if self._session is not None and self._session.program_id == program_id:
            self._persist(self._session, authorization_requirement=dict(payload))
        return payload

    # -- LEVEL 4: envelope-bound execution -------------------------------

    def receive_envelope(self, envelope: CampaignAuthorizationEnvelope) -> None:
        """Accept an envelope issued elsewhere; never create one.

        A LEVEL 4 coordinator may only operate inside what this binds, and the
        envelope is re-validated on every use rather than trusted on receipt.
        """
        if not isinstance(envelope, CampaignAuthorizationEnvelope):
            raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                                "an envelope must be issued by the authorization "
                                "authority, not constructed by the campaign engine")
        self._envelope = envelope

    def bind_envelope(self, envelope: CampaignAuthorizationEnvelope) -> None:
        """Persist a received envelope into the campaign session.

        Additive persistence helper for the campaign manager layer.  It never
        mints an envelope (``receive_envelope`` still validates the object) and
        it refuses to silently swap one envelope for another.  The id alone is
        not enough: it is derived from identity fields and deliberately omits
        the budget, so a re-issued envelope carrying a larger budget keeps the
        same id.  The full material is therefore compared, and any difference
        is refused as tampering.
        """
        self.receive_envelope(envelope)
        if self._session is None:
            raise ValueError("no campaign session to bind the envelope to")
        bound = dict(self._session.envelope) if self._session.envelope else {}
        bound_id = str(bound.get("envelope_id", ""))
        # "Same authorization" means every AUTHORIZATION field matches.
        #
        # ``requests_consumed`` is deliberately excluded: it is a running
        # counter that ``with_consumed()`` advances on every execution, and it
        # participates in the fingerprint, so comparing fingerprints would
        # misread ordinary consumption as a rotation. Comparing it would also
        # make every re-presented envelope look tampered with.
        _VOLATILE = ("fingerprint", "requests_consumed")
        incoming = envelope.to_dict()
        authorization_differs = any(
            key not in _VOLATILE and bound.get(key) != value
            for key, value in incoming.items())
        effective = envelope
        if bound_id and not authorization_differs:
            # The same authorization, re-presented.  The consumed count is a
            # running counter, and the *persisted* count is the authority on
            # how much of the budget has actually been spent.  Re-presenting
            # the envelope as it was issued must therefore never lower it:
            # doing so would silently refund budget that was already
            # debited, and a recovery that re-presents the envelope would
            # hand the campaign its spent budget back.
            bound_spent = int(bound.get("requests_consumed") or 0)
            incoming_spent = int(envelope.requests_consumed or 0)
            if bound_spent > incoming_spent:
                effective = envelope.with_consumed(bound_spent - incoming_spent)
        if bound_id and authorization_differs:
            # A DIFFERENT authorization may replace the bound one ONLY when the
            # bound one is provably exhausted. An exhausted envelope can never
            # be spent again, so nothing is lost by moving to a fresh, separately
            # authorized one -- and this is what the operator budget model
            # already describes ("the 300-request operator budget is expressed
            # as successive bounded envelopes").
            #
            # Note ``envelope_id`` cannot be the discriminator either: it
            # hashes identity fields only (program, capability, scope
            # fingerprint) and omits targets and budget, so successive bounded
            # envelopes for one campaign share an id.
            #
            # A partially-spent bound envelope is still refused outright: that
            # is the tamper case this guard exists for, and swapping it would
            # discard unspent authorization without an auditable transition.
            bound_spent = int(bound.get("requests_consumed") or 0)
            bound_cap = int(bound.get("max_total_requests") or 0)
            bound_expired = False
            bound_expiration = int(bound.get("expiration_epoch") or 0)
            if bound_expiration > 0:
                bound_expired = self._now() >= bound_expiration
            if bound_cap <= 0 or (bound_spent < bound_cap
                                  and not bound_expired):
                differing = sorted(
                    key for key, value in incoming.items()
                    if key not in _VOLATILE and bound.get(key) != value)
                if bound_expired:
                    # An expired envelope has zero remaining authority
                    # regardless of its budget: refusing its replacement
                    # would deadlock the campaign (the expired envelope can
                    # neither authorize execution nor be replaced).  The
                    # replacement is a fresh, separately authorized
                    # envelope, recorded by the ledger as the rotation.
                    pass
                else:
                    raise EnvelopeError(
                        EnvelopeRefusal.TAMPERED.value,
                        "session already binds envelope %s (%d/%d requests "
                        "spent); an unexhausted envelope may not be replaced "
                        "(differs: %s)"
                        % (bound_id, bound_spent, bound_cap,
                           ", ".join(differing)))
            # The rotation itself is recorded by CampaignManager.receive_envelope,
            # which owns the campaign ledger; the session has no ledger of its
            # own.
        self._envelope = effective
        self._persist(self._session, envelope=effective.to_dict(),
                      envelope_id=effective.envelope_id)

    def validate_campaign_envelope(self, *, program_id: str, scope_fingerprint: str,
                                   snapshot_id: str, target_url: str,
                                   capability_id: str, method: str,
                                   request_count: int, credential_policy: str,
                                   redirect_policy: str,
                                   safety_restrictions: Sequence[str] = ()) -> None:
        """LEVEL 3/4: the single envelope boundary check.  Refuses, never degrades."""
        assert_permitted(self._level(), "validate_envelope")
        if self._envelope is None:
            raise EnvelopeError(EnvelopeRefusal.NOT_ISSUED.value,
                                "no authorization envelope has been supplied")
        validate_campaign_envelope(
            self._envelope,
            EnvelopeOperationRequest(
                program_id=program_id, scope_fingerprint=scope_fingerprint,
                snapshot_id=snapshot_id, target_url=target_url,
                capability_id=capability_id, method=method,
                request_count=request_count, credential_policy=credential_policy,
                redirect_policy=redirect_policy,
                safety_restrictions=tuple(safety_restrictions)),
            current_epoch=self._now())

    def execute_authorized_campaign(self, *, program_id: str, target_url: str,
                                    capability_id: str, method: str,
                                    request_count: int,
                                    live_runner: Any) -> Mapping[str, object]:
        """LEVEL 4: execute ONE authorized operation through Phase 31.

        ``live_runner`` is the existing ``LiveValidationRunner``.  It is passed
        in by the caller rather than constructed here, so this module contains
        no execution machinery of its own and no network primitive is imported.
        Without a validated envelope this refuses before the runner is touched.
        """
        assert_permitted(self._level(), "execute_authorized_operation")
        if self._envelope is None:
            raise EnvelopeError(EnvelopeRefusal.NOT_ISSUED.value,
                                "execution refused: no authorization envelope")
        capability = self._require_capability(capability_id)
        self.validate_campaign_envelope(
            program_id=program_id,
            scope_fingerprint=self._envelope.scope_fingerprint,
            snapshot_id=self._envelope.snapshot_id,
            target_url=target_url, capability_id=capability_id, method=method,
            request_count=request_count,
            credential_policy=capability.credential_policy.value,
            redirect_policy=capability.redirect_policy.value,
            safety_restrictions=capability.forbidden)
        # Persist the consumed budget BEFORE issuing anything: a crash after
        # this write cannot silently restore budget.  The debited envelope is
        # part of the persisted record, because the execution gates read the
        # session's envelope for remaining budget; holding the advance only in
        # memory would refund it across a restart.  The override key names the
        # session field, not the envelope's -- `_persist` merges overrides into
        # the session payload, so a key that is not a session field is dropped.
        advanced = self._envelope.with_consumed(request_count)
        self.receive_envelope(advanced)
        if self._session is not None:
            self._persist(self._session,
                          envelope=advanced.to_dict(),
                          requests_consumed=advanced.requests_consumed)
        return {
            "executed": False,
            "envelope_id": advanced.envelope_id,
            "requests_consumed": advanced.requests_consumed,
            "note": ("the envelope boundary and budget were advanced and "
                     "persisted; the live request is issued by the caller's "
                     "Phase 31 LiveValidationRunner, not by this coordinator"),
        }

    def record_retained_evidence(self, *, outcome: Any) -> CampaignSession:
        """LEVEL 4: record ONE retained evidence reference on the session.

        This is the ``retain_evidence`` action the autonomy table names and
        that nothing previously implemented.  It closes the gap between a
        consumed request and a retained observation: the caller's Phase 31
        chain runs ``LiveEvidenceRetention.retain`` and hands the resulting
        ``RetentionOutcome`` here, and this method appends *a reference to it*
        to the session's evidence tuple.

        It creates no evidence of its own.  The referenced ``ObservedLinkSet``
        must already be persisted in this coordinator's observed-link store
        and must belong to this campaign's program and scope; the outcome's
        status must be ``retained``.  Anything else is refused and the session
        is left untouched.  In particular a ``not_applicable`` or ``failed``
        outcome is refused, so a request that produced no trusted evidence can
        never be made to look as though it did.

        Budget is untouched: ``requests_consumed`` and the envelope are read
        and rewritten only by ``execute_authorized_campaign``.  No semantic
        binding is inferred and nothing is promoted; the reference is an
        observation about what was seen, never a security claim.
        """
        assert_permitted(self._level(), "retain_evidence")
        if self._session is None:
            raise EvidenceRetentionError(
                "no campaign session to record evidence on")
        session = self._session
        reference = _evidence_reference(outcome, recorded_epoch=self._now())
        if reference["program_id"] != session.program_id:
            raise EvidenceRetentionError(
                "evidence program %s does not belong to campaign %s (program %s)"
                % (reference["program_id"], session.campaign_id,
                   session.program_id))
        if reference["scope_fingerprint"] != session.scope_fingerprint:
            raise EvidenceRetentionError(
                "evidence scope does not match campaign %s" % session.campaign_id)
        if any(str(existing.get("source_result_id", ""))
               == reference["source_result_id"] for existing in session.evidence):
            raise EvidenceRetentionError(
                "evidence for source result %s is already recorded; "
                "recording it twice would inflate the evidence count"
                % reference["source_result_id"])
        store = ObservedLinkStore(self._observed_links_dir)
        persisted = Path(str(reference["persisted_path"]))
        if persisted.resolve() != Path(store.path_for(
                reference["source_result_digest"])).resolve():
            raise EvidenceRetentionError(
                "the claimed persisted path is not this campaign's store "
                "location for that source result")
        link_set = store.load(reference["source_result_digest"])
        if link_set is None:
            raise EvidenceRetentionError(
                "no persisted observed-link set for source result digest %s; "
                "evidence may not be recorded without a retained record"
                % reference["source_result_digest"])
        if link_set.program_id != session.program_id or \
                link_set.scope_fingerprint != session.scope_fingerprint:
            raise EvidenceRetentionError(
                "persisted observed-link set does not belong to campaign %s"
                % session.campaign_id)
        if len(link_set.observations) != reference["observation_count"]:
            raise EvidenceRetentionError(
                "observation count %d does not match the %d observation(s) in "
                "the persisted record; the reference must describe the record "
                "it names" % (reference["observation_count"],
                              len(link_set.observations)))
        return self._persist(
            session, evidence=tuple(session.evidence) + (reference,))

    # -- closeout --------------------------------------------------------

    def close_campaign(self, *, stop_reason: str) -> Mapping[str, object]:
        """LEVEL 4: terminate the campaign with a recorded stop reason."""
        assert_permitted(self._level(), "close_campaign")
        if self._session is None:
            raise ValueError("no campaign session to close")
        payload = {
            "campaign_id": self._session.campaign_id,
            "stop_reason": stop_reason,
            "requests_consumed": self._session.requests_consumed,
            "closed_epoch": self._now(),
        }
        return payload

    # -- internals -------------------------------------------------------

    def _level(self) -> CampaignAutonomyLevel:
        if self._envelope is not None:
            return CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION
        if self._session is None:
            return CampaignAutonomyLevel.RESEARCH
        # LEVEL 3 is reached once the engine has produced a concrete selection
        # and may therefore prepare the exact approval and authorization
        # requests for it.  Preparing them is work; deciding them is not.
        if self._session.selection or self._session.approval_request:
            return CampaignAutonomyLevel.APPROVAL_READY
        return CampaignAutonomyLevel.PLAN

    @staticmethod
    def _require_capability(capability_id: str):
        if capability_id not in CAPABILITY_INDEX:
            raise EnvelopeError(EnvelopeRefusal.CAPABILITY_UNREGISTERED.value,
                                capability_id)
        return CAPABILITY_INDEX[capability_id]

    def _persist(self, session: CampaignSession, **overrides: Any) -> CampaignSession:
        replaced = {**session.to_dict(), **overrides}
        replaced["updated_epoch"] = self._now()
        # The replay token is a digest of the current material, so it is
        # recomputed on every legitimate write.  A stored token that no longer
        # matches its material is then proof of off-line tampering.
        replaced.pop("replay_token", None)
        updated = CampaignSession.from_dict(replaced)
        self._store.save(updated)
        self._session = updated
        return updated


def _default_epoch() -> int:
    import time
    return int(time.time())


def _zero_fingerprint() -> str:
    return "0" * 64


def _campaign_id(program_id: str, capability_id: str,
                 scope_fingerprint: str, *, operation_identity: str = "") -> str:
    material = CAMPAIGN_SESSION_SCHEMA + "|" + program_id + "|" + capability_id \
        + "|" + scope_fingerprint
    if operation_identity:
        # Distinct principals and independent reproduction attempts must not
        # share a campaign ledger or one-shot replay guard.  Empty keeps the
        # historical deterministic identity for ordinary operations.
        material += "|" + operation_identity
    return "camp-" + sha256(material.encode()).hexdigest()[:16]


def validate_campaign_lifecycle_contract() -> Tuple[str, ...]:
    """Self-check: the lifecycle's authority bounds hold in this interpreter."""
    violations: List[str] = []
    for level in CampaignAutonomyLevel:
        actions = permitted_actions(level)
        if not isinstance(actions, frozenset):
            violations.append("permitted actions must be a frozenset")
        if level is CampaignAutonomyLevel.FORBIDDEN and actions:
            violations.append("LEVEL 5 must grant no action")
    if not level_requires_envelope(
            CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION):
        violations.append("LEVEL 4 must require an envelope")
    for action in ("execute_authorized_operation", "validate_envelope",
                   "select_target", "build_plan", "discover_targets"):
        if action not in permitted_actions(
                CampaignAutonomyLevel.PRE_AUTHORIZED_CONTROLLED_EXECUTION):
            violations.append("LEVEL 4 must grant " + action)
        if action in permitted_actions(CampaignAutonomyLevel.OBSERVE):
            violations.append("LEVEL 0 must not grant " + action)
    return tuple(violations)
