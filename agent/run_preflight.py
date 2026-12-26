"""Pre-start preflight for an operator-initiated run.

The GUI's ``POST /api/run/start`` used to write a start request and report
success even when nothing could come of it: the request is durable, and the run
would only fail later inside the supervisor's selection stage.  An operator
pressing Start therefore had no way to learn *why* nothing would happen.

This module answers one question, offline and read-only: **what is currently
blocking a run from starting?**  It reads only the existing durable stores and
the existing configuration, and it reports a typed blocker for each unmet
condition.

WHAT IT IS NOT.

* It is not a gate and it authorizes nothing.  A clean preflight report is not
  permission, and the run still faces every existing gate, scope check,
  approval, envelope and budget control at its own stage.
* It never contacts a target, a provider, or any network service.  Provider
  "availability" is a *configuration* check -- is a provider declared and is its
  named environment variable present -- not a liveness probe.
* It never invents a condition the gates would not also enforce.

Blockers are returned, not raised: the operator sees all of them at once, so a
single Start press is one honest diagnosis rather than a series of surprises.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "PreflightBlocker", "PreflightReport", "RunPreflight", "preflight_run_start",
]

PREFLIGHT_SCHEMA_VERSION = "bbh-run-preflight-v1"


class BlockerCode(str, Enum):
    """Why a run cannot start right now."""

    STORAGE_NOT_WRITABLE = "storage_not_writable"
    NO_PROGRAMS_INDEXED = "no_programs_indexed"
    NO_ELIGIBLE_CANDIDATE = "no_eligible_candidate"
    ACTIVE_RUN_IN_FLIGHT = "active_run_in_flight"
    SUPERVISOR_OFFLINE = "supervisor_offline"
    CONFIGURATION_INVALID = "configuration_invalid"
    NO_PROVIDER_DECLARED = "no_provider_declared"
    PROVIDER_KEY_MISSING = "provider_key_missing"
    PROGRAM_RECORD_UNREADABLE = "program_record_unreadable"
    APPROVAL_REQUIRED_BEFORE_START = "approval_required_before_start"
    # Deliberately absent: AUTHORIZATION_*, SCOPE_*, BUDGET_*.  Those are
    # per-step gates decided at execution time under Phase 31; a pre-start
    # report must not pre-empt or second-guess them.


@dataclass(frozen=True)
class PreflightBlocker:
    """One reason a run cannot start, with the exact evidence for it."""

    code: BlockerCode
    summary: str
    detail: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        return {
            "code": self.code.value,
            "summary": self.summary,
            "detail": self.detail,
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "PreflightBlocker":
        return cls(
            code=BlockerCode(payload.get("code", "")),
            summary=str(payload.get("summary", "")),
            detail=str(payload.get("detail", "")),
            remediation=str(payload.get("remediation", "")))


@dataclass(frozen=True)
class PreflightReport:
    """The result of a pre-start check.

    ``may_start`` is true only when there are no blockers.  The report is
    advisory: it never grants authority, and a run that starts anyway faces
    every existing gate.
    """

    data_dir: str
    blockers: Tuple[PreflightBlocker, ...] = ()
    program_count: int = 0
    eligible_count: int = 0
    active_run_id: Optional[str] = None
    supervisor_online: bool = False
    providers_declared: int = 0
    checked_epoch: int = 0

    @property
    def may_start(self) -> bool:
        return not self.blockers

    def to_dict(self) -> dict:
        return {
            "schema_version": PREFLIGHT_SCHEMA_VERSION,
            "data_dir": self.data_dir,
            "may_start": self.may_start,
            "blockers": [item.to_dict() for item in self.blockers],
            "program_count": self.program_count,
            "eligible_count": self.eligible_count,
            "active_run_id": self.active_run_id,
            "supervisor_online": self.supervisor_online,
            "providers_declared": self.providers_declared,
            "checked_epoch": self.checked_epoch,
            "authorization_implied": False,
            "boundary": "STOP",
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "PreflightReport":
        """Restore a report.  ``may_start`` is recomputed from the blockers.

        It is never read from the payload: a stored report claiming
        ``may_start: true`` with blockers present must not come back clean.
        """
        if not isinstance(payload, Mapping):
            raise ValueError("a preflight report payload must be a mapping")
        blockers = payload.get("blockers") or ()
        if not isinstance(blockers, Sequence):
            raise ValueError("a preflight report's blockers must be a sequence")
        return cls(
            data_dir=str(payload.get("data_dir", "")),
            blockers=tuple(PreflightBlocker.from_dict(item) for item in blockers),
            program_count=int(payload.get("program_count", 0) or 0),
            eligible_count=int(payload.get("eligible_count", 0) or 0),
            active_run_id=(str(payload["active_run_id"])
                           if payload.get("active_run_id") else None),
            supervisor_online=bool(payload.get("supervisor_online", False)),
            providers_declared=int(payload.get("providers_declared", 0) or 0),
            checked_epoch=int(payload.get("checked_epoch", 0) or 0),
        )


_ACTIVE_RUN_STATUSES = frozenset({"queued", "running", "awaiting_input"})


class RunPreflight:
    """Answers "what blocks a run from starting?" from existing durable state."""

    def __init__(self, data_dir: str | Path,
                 supervisor_status: Optional[Mapping[str, Any]] = None,
                 settings: Any = None) -> None:
        self._data_dir = Path(data_dir)
        self._supervisor_status = dict(supervisor_status or {})
        self._settings = settings

    # -- public ---------------------------------------------------------------

    def check(self, *, approval_reference: str = "",
              require_provider_key: bool = True) -> PreflightReport:
        """Run every offline check and report what it found.

        ``require_provider_key`` is false for a run that declares no AI work,
        so a purely deterministic run is not blocked by a missing key it never
        needed.
        """
        blockers: List[PreflightBlocker] = []
        blocker = self._check_storage()
        if blocker is not None:
            blockers.append(blocker)

        program_count, eligible, selection = self._check_candidates()
        if program_count == 0:
            blockers.append(PreflightBlocker(
                code=BlockerCode.NO_PROGRAMS_INDEXED,
                summary="No stored programs to rank.",
                detail="data/programs contains no readable program records.",
                remediation="Run 'bbh ingest' to store program records."))
        elif not eligible:
            blockers.append(PreflightBlocker(
                code=BlockerCode.NO_ELIGIBLE_CANDIDATE,
                summary="No stored program is eligible for a run.",
                detail=str(selection.get("no_eligible_candidate_reason")
                           or "the deterministic ranker selected nothing"),
                remediation=str(selection.get("next_action")
                                or "resolve the named eligibility failure, "
                                   "then start again")))

        active_id = self._active_run_id()
        if active_id is not None:
            blockers.append(PreflightBlocker(
                code=BlockerCode.ACTIVE_RUN_IN_FLIGHT,
                summary="A run is already in progress.",
                detail="run " + active_id + " has not reached a terminal state.",
                remediation="Wait for it to finish, or stop it from the "
                            "orchestration view."))

        supervisor_online = bool(self._supervisor_status.get("ui_status", "") == "online")
        if not supervisor_online:
            blockers.append(PreflightBlocker(
                code=BlockerCode.SUPERVISOR_OFFLINE,
                summary="The run supervisor is not running.",
                detail="no fresh supervisor heartbeat was found; a start "
                       "request would wait on disk for one.",
                remediation="Start 'bbh gui' (it spawns the supervisor), or run "
                            "'python -m bugbounty.run_supervisor.daemon'."))

        blockers.extend(self._check_providers(require_provider_key))
        blocker = self._check_approval(approval_reference)
        if blocker is not None:
            blockers.append(blocker)

        return PreflightReport(
            data_dir=str(self._data_dir),
            blockers=tuple(blockers),
            program_count=program_count,
            eligible_count=len(eligible),
            active_run_id=active_id,
            supervisor_online=supervisor_online,
            providers_declared=len(getattr(self._settings, "providers", ()) or ()),
            checked_epoch=_now_epoch(),
        )

    # -- checks ---------------------------------------------------------------

    def _check_storage(self) -> Optional[PreflightBlocker]:
        programs = self._data_dir / "programs"
        if not programs.is_dir():
            return PreflightBlocker(
                code=BlockerCode.STORAGE_NOT_WRITABLE,
                summary="The data directory has no programs folder.",
                detail=str(programs),
                remediation="Run 'bbh ingest', or point the app at an existing "
                            "data directory.")
        try:
            next(programs.iterdir())
        except StopIteration:
            return None                     # empty but writable: not a blocker
        except OSError as exc:
            return PreflightBlocker(
                code=BlockerCode.STORAGE_NOT_WRITABLE,
                summary="The programs directory cannot be read.",
                detail=_safe_text(exc),
                remediation="Check the directory's permissions.")
        return None

    def _check_candidates(self) -> Tuple[int, List[Mapping[str, Any]], Dict[str, Any]]:
        """Rank the stored programs exactly as the supervisor would."""
        try:
            from agent.run_service import select_run_candidate
            report = select_run_candidate(str(self._data_dir))
        except Exception as exc:  # noqa: BLE001 - a read failure is a finding
            return 0, [], {"no_eligible_candidate_reason": _safe_text(exc)}
        candidates = [item for item in (report.get("candidates") or [])
                      if isinstance(item, Mapping)]
        program_count = int(report.get("total_scanned") or len(candidates))
        eligible = [item for item in candidates if item.get("eligible")]
        return program_count, eligible, dict(report)

    def _active_run_id(self) -> Optional[str]:
        try:
            from agent.run_lifecycle import RunStore
            active = RunStore(self._data_dir / "runs").active()
        except Exception:  # noqa: BLE001 - an unreadable store is not a start
            return None
        if active is None:
            return None
        if str(getattr(active, "status", "")) in _ACTIVE_RUN_STATUSES:
            return str(getattr(active, "run_id", "") or None)
        return None

    def _check_providers(self, require_key: bool) -> List[PreflightBlocker]:
        providers = list(getattr(self._settings, "providers", ()) or ())
        if not providers:
            return [PreflightBlocker(
                code=BlockerCode.NO_PROVIDER_DECLARED,
                summary="No model provider is configured.",
                detail="config/settings.json declares no providers.",
                remediation="Declare a provider in config/settings.json.")]
        if not require_key:
            return []
        import os

        missing = [str(getattr(item, "api_key_env", "") or "") for item in providers
                   if getattr(item, "api_key_env", "") and not os.environ.get(
                       str(getattr(item, "api_key_env", "")))]
        if not missing:
            return []
        return [PreflightBlocker(
            code=BlockerCode.PROVIDER_KEY_MISSING,
            summary="A declared provider has no API key in the environment.",
            detail="unset environment variables: " + ", ".join(sorted(set(missing))),
            remediation="Set the named environment variables in your .env; the "
                        "values are never printed here.")]

    def _check_approval(self, approval_reference: str) -> Optional[PreflightBlocker]:
        """Record what the caller already holds.

        This does not *require* an approval: the execution stage requires one.
        It records whether one is present so the operator is not surprised by
        an input request later, and it never treats a reference as authority.
        """
        if approval_reference.strip():
            return None
        return PreflightBlocker(
            code=BlockerCode.APPROVAL_REQUIRED_BEFORE_START,
            summary="No approval reference was supplied.",
            detail="the run will pause for an approval when it reaches the "
                   "approval stage.",
            remediation="Supply the approval reference, or answer the request "
                        "the run raises at that stage.")


def preflight_run_start(data_dir: str | Path,
                        supervisor_status: Optional[Mapping[str, Any]] = None,
                        settings: Any = None,
                        approval_reference: str = "",
                        require_provider_key: bool = True) -> PreflightReport:
    """The one function a caller needs."""
    return RunPreflight(data_dir, supervisor_status=supervisor_status,
                         settings=settings).check(
        approval_reference=approval_reference,
        require_provider_key=require_provider_key)


def _now_epoch() -> int:
    import time

    return int(time.time())


def _safe_text(value: Any) -> str:
    """A bounded, non-secret rendering of an error or path."""
    text = str(value)
    if len(text) > 300:
        text = text[:300] + "…"
    return text
