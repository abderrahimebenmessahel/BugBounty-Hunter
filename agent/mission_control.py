"""Phase 30 Operator Control Plane: mission planning + persistence.

The MINIMUM generic abstraction for FUTURE explicitly human-authorized
missions (the Phase-21 GitHub runner stays untouched for historical
compatibility). This is HUMAN-GATED ORCHESTRATION ONLY:

- The human selects the program, target, scope, budget, and stop
  conditions — all supplied explicitly in `MissionPlan`; the module
  discovers/selects NOTHING.
- `MissionState` persists deterministically (JSON via the existing
  StateStore conventions) and is restart-safe; stale state fails closed.
- NO autonomous mission launching. NO platform contact. NO network.
- Explicit SIMULATED/LIVE mission provenance: Phase 30 missions are
  SIMULATED_OFFLINE; no function here can create a LIVE mission.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

__all__ = [
    "MISSION_SCHEMA_VERSION",
    "MissionProvenance",
    "MissionStateEnum",
    "MissionPlan",
    "MissionState",
    "MissionControlError",
    "create_mission_state",
    "create_live_mission_state",
    "transition_mission_state",
    "emergency_stop_mission",
    "is_stopped",
    "save_mission_state",
    "load_mission_state",
]

MISSION_SCHEMA_VERSION = "bbh-mission-v1"


class MissionProvenance(str, Enum):
    """Mission provenance. Phase 30 supports ONLY SIMULATED_OFFLINE —
    no function creates a LIVE mission."""
    SIMULATED_OFFLINE = "simulated_offline"
    LIVE_REAL = "live_real"


class MissionStateEnum(str, Enum):
    """Mission lifecycle states (never skipped; fail-closed transitions)."""
    PLANNED = "planned"
    APPROVAL_REQUIRED = "approval_required"
    APPROVED = "approved"
    AUTHORIZATION_REQUIRED = "authorization_required"
    AUTHORIZED = "authorized"
    EXECUTABLE = "executable"
    EXECUTED = "executed"
    EVIDENCE_COLLECTED = "evidence_collected"
    ASSESSED = "assessed"
    HUMAN_REVIEW = "human_review"
    BLOCKED = "blocked"

    def can_transition_to(self, next_state: "MissionStateEnum") -> bool:
        """Deterministic forward-only transitions (BLOCKED is terminal).
        No skipping: the next state must be exactly one step forward."""
        if self is MissionStateEnum.BLOCKED:
            return False
        cur = _MISSION_STATE_ORDER.get(self)
        nxt = _MISSION_STATE_ORDER.get(next_state)
        if cur is None or nxt is None:
            return False
        return nxt == cur + 1


_MISSION_STATE_ORDER: Dict[MissionStateEnum, int] = {
    MissionStateEnum.PLANNED: 0,
    MissionStateEnum.APPROVAL_REQUIRED: 1,
    MissionStateEnum.APPROVED: 2,
    MissionStateEnum.AUTHORIZATION_REQUIRED: 3,
    MissionStateEnum.AUTHORIZED: 4,
    MissionStateEnum.EXECUTABLE: 5,
    MissionStateEnum.EXECUTED: 6,
    MissionStateEnum.EVIDENCE_COLLECTED: 7,
    MissionStateEnum.ASSESSED: 8,
    MissionStateEnum.HUMAN_REVIEW: 9,
    MissionStateEnum.BLOCKED: -1,
}


class MissionControlError(ValueError):
    """Fail-closed mission-control rejection."""


@dataclass(frozen=True)
class MissionPlan:
    """Human-supplied mission plan. Every field is explicit — the module
    discovers nothing."""
    mission_id: str                     # deterministic content digest
    program_id: str
    target_reference: str               # sanitized by the caller pipeline
    scope_summary: str
    provenance: MissionProvenance       # SIMULATED_OFFLINE in Phase 30
    budget_summary: Dict[str, int]      # e.g. race budget (deterministic)
    stop_conditions: Tuple[str, ...]
    human_selected_by: str              # operator identity (audit trail)
    created_orders: int = 0             # caller-supplied ordering nonce (deterministic)

    def to_dict(self) -> dict:
        return {
            "mission_id": self.mission_id,
            "program_id": self.program_id,
            "target_reference": self.target_reference,
            "scope_summary": self.scope_summary,
            "provenance": self.provenance.value,
            "budget_summary": dict(self.budget_summary),
            "stop_conditions": list(self.stop_conditions),
            "human_selected_by": self.human_selected_by,
            "created_orders": self.created_orders,
        }


@dataclass(frozen=True)
class MissionState:
    """Deterministic mission state (restart-safe snapshot)."""
    plan: MissionPlan
    state: MissionStateEnum
    execution_history: Tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": MISSION_SCHEMA_VERSION,
            "plan": self.plan.to_dict(),
            "state": self.state.value,
            "execution_history": list(self.execution_history),
        }


def create_mission_state(plan: MissionPlan) -> MissionState:
    """Create a deterministic initial mission state (PLANNED)."""
    if not isinstance(plan, MissionPlan):
        raise MissionControlError(
            f"create_mission_state requires a MissionPlan, got "
            f"{type(plan).__name__}")
    if not plan.program_id or not plan.program_id.strip():
        raise MissionControlError("mission program_id is required")
    if not plan.target_reference or not plan.target_reference.strip():
        raise MissionControlError("mission target_reference is required")
    if plan.provenance is not MissionProvenance.SIMULATED_OFFLINE:
        raise MissionControlError(
            "Phase 30 supports ONLY SIMULATED_OFFLINE missions; live "
            "missions require separate explicit human authorization "
            "infrastructure")
    return MissionState(plan=plan, state=MissionStateEnum.PLANNED,
                        execution_history=())


def transition_mission_state(state: MissionState,
                             next_state: MissionStateEnum,
                             rationale: str) -> MissionState:
    """Deterministic, forward-only, fail-closed state transition.
    Skipped states and BLOCKED-terminal attempts are refused."""
    if not isinstance(state, MissionState):
        raise MissionControlError("transition requires a MissionState")
    if not isinstance(rationale, str) or not rationale.strip():
        raise MissionControlError("transition rationale is required")
    if not state.state.can_transition_to(next_state):
        raise MissionControlError(
            f"illegal mission transition {state.state.value!r} → "
            f"{next_state.value!r} (forward-only, no skipping)")
    return MissionState(
        plan=state.plan, state=next_state,
        execution_history=state.execution_history + (
            f"{state.state.value}->{next_state.value}: {rationale}",))


def emergency_stop_mission(state: MissionState, rationale: str) -> MissionState:
    """Phase 31.11: deterministic emergency stop. From ANY non-terminal
    state, BLOCKED is entered with the stop rationale recorded. A
    BLOCKED mission can never transition forward (terminal)."""
    if not isinstance(state, MissionState):
        raise MissionControlError("emergency stop requires a MissionState")
    if not isinstance(rationale, str) or not rationale.strip():
        raise MissionControlError("emergency stop rationale is required")
    if state.state is MissionStateEnum.BLOCKED:
        return state  # idempotent
    return MissionState(
        plan=state.plan, state=MissionStateEnum.BLOCKED,
        execution_history=state.execution_history + (
            f"EMERGENCY_STOP from {state.state.value}: {rationale}",))


def is_stopped(state: MissionState) -> bool:
    """Whether the mission is stopped (BLOCKED is terminal)."""
    return state.state is MissionStateEnum.BLOCKED


def create_live_mission_state(plan: MissionPlan) -> MissionState:
    """Phase 31.11: create a LIVE mission state. Requires an explicit
    human authorization reference embedded in the plan's
    human_selected_by field (audit trail). The Phase 30
    create_mission_state SIMULATED gate is preserved unchanged."""
    if not isinstance(plan, MissionPlan):
        raise MissionControlError("create_live_mission_state requires a MissionPlan")
    if plan.provenance is not MissionProvenance.LIVE_REAL:
        raise MissionControlError(
            "create_live_mission_state requires a LIVE_REAL plan")
    if (not plan.human_selected_by
            or not plan.human_selected_by.strip()):
        raise MissionControlError(
            "live mission requires an operator identity (human_selected_by)")
    if not plan.mission_id or not plan.mission_id.strip():
        raise MissionControlError("live mission requires a mission_id")
    if not plan.program_id or not plan.program_id.strip():
        raise MissionControlError("live mission requires a program_id")
    if not plan.target_reference or not plan.target_reference.strip():
        raise MissionControlError("live mission requires a target_reference")
    if not plan.scope_summary or not plan.scope_summary.strip():
        raise MissionControlError("live mission requires an explicit scope_summary")
    if not plan.stop_conditions or any(
            not isinstance(item, str) or not item.strip()
            for item in plan.stop_conditions):
        raise MissionControlError("live mission requires explicit stop_conditions")
    return MissionState(plan=plan, state=MissionStateEnum.PLANNED,
                        execution_history=())


def save_mission_state(state: MissionState, missions_dir) -> str:
    """Deterministic persistence via the existing StateStore conventions
    (JSON file keyed by mission_id)."""
    from state.store import StateStore
    store = StateStore(missions_dir)
    store.save(state.plan.mission_id, state.to_dict())
    return state.plan.mission_id


def load_mission_state(missions_dir, mission_id: str) -> Optional[MissionState]:
    """Deterministic reload; stale/unknown schema fails closed."""
    from state.store import StateStore
    store = StateStore(missions_dir)
    data = store.load(mission_id)
    if data is None:
        return None
    if data.get("schema_version") != MISSION_SCHEMA_VERSION:
        raise MissionControlError(
            f"stale mission state schema {data.get('schema_version')!r}; "
            "fail-closed (no silent reinterpretation)")
    plan_data = data["plan"]
    plan = MissionPlan(
        mission_id=plan_data["mission_id"],
        program_id=plan_data["program_id"],
        target_reference=plan_data["target_reference"],
        scope_summary=plan_data["scope_summary"],
        provenance=MissionProvenance(plan_data["provenance"]),
        budget_summary=dict(plan_data["budget_summary"]),
        stop_conditions=tuple(plan_data["stop_conditions"]),
        human_selected_by=plan_data["human_selected_by"],
        created_orders=plan_data.get("created_orders", 0),
    )
    return MissionState(
        plan=plan,
        state=MissionStateEnum(data["state"]),
        execution_history=tuple(data["execution_history"]),
    )


def derive_mission_id(program_id: str, target_reference: str,
                      provenance: MissionProvenance) -> str:
    """Deterministic mission id (content digest; documented components)."""
    canonical = "|".join(["mission-v1", program_id, target_reference,
                          provenance.value])
    return "msn-" + hashlib.sha256(
        canonical.encode("utf-8", errors="replace")).hexdigest()[:16]
