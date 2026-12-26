"""Deterministic candidate selection for an autonomous run.

This module answers exactly one question: *which persisted program record
should the next run consider?*  It is pure, read-only and offline.  It
grants no authority, widens no scope, and never performs network I/O.

Three separations are load-bearing here, and they are the reason this module
exists rather than a line inside the GUI:

* **Discovery is not authorization.**  A program may be the best candidate
  and still have no approval and no authorization envelope.  Selecting it is
  never the same as being permitted to test it; the run stops honestly at
  the authorization gate instead of pretending it may proceed.
* **Eligibility is not preference.**  The hard criteria decide whether a
  program can be considered at all; the soft criteria only order the ones
  that can.  A program that fails a hard criterion is excluded with a
  reason, never scored down into the bottom of a list.
* **Selection is not a free choice.**  The same stored records and the same
  selection history always produce the same winner, and the tie-break is
  the program id, so two runs over the same state agree.

The eligibility ground truth is not re-implemented here: the concrete
in-scope assets are the ones the engine itself would discover, obtained from
:func:`agent.campaign_target_selection.discover_campaign_targets`.  A
program with no discoverable asset is ineligible because the engine could
not act on it, not because this module guessed.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from agent.campaign_target_selection import TargetDiscovery, discover_campaign_targets
from models.program import Program, ProgramStatus
from scope_validator import ScopeValidator

SELECTION_SCHEMA_VERSION = "bbh-program-candidate-selection-v1"

#: Hard criteria.  A candidate that fails any of them is not eligible.
ELIGIBILITY_CRITERIA: Tuple[str, ...] = (
    "program_record_readable",
    "scope_present",
    "scope_non_empty",
    "has_concrete_in_scope_asset",
    "program_not_closed",
    "program_not_paused",
)

#: Soft criteria.  They order the eligible candidates; they never exclude.
SCORING_CRITERIA: Tuple[str, ...] = (
    "offers_bounty",
    "concrete_asset_coverage",
    "program_status_active",
    "platform_known",
    "not_previously_blocked",
    "not_previously_selected",
)

#: Terminal outcomes that make a program a poor repeat choice.  A blocked
#: candidate is not *forbidden* -- if it is the only eligible one, it is
#: still selected and the run blocks again, honestly.
_BLOCKING_OUTCOMES = frozenset({
    "blocked", "error", "failed", "budget_exhausted", "stopped",
    "no_finding_within_tested_coverage",
})

#: Weight of each soft criterion.
_CRITERION_WEIGHTS: Mapping[str, int] = {
    "offers_bounty": 4,
    "concrete_asset_coverage": 4,
    "program_status_active": 2,
    "platform_known": 1,
    "not_previously_blocked": 3,
    "not_previously_selected": 1,
}

#: How many concrete target URLs a candidate carries in its preview.
_TARGET_PREVIEW_LIMIT = 5


@dataclass(frozen=True)
class SelectionCriterion:
    """One criterion's verdict for one candidate, with its evidence."""

    name: str
    satisfied: bool
    detail: str
    weight: int = 0
    hard: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "satisfied": self.satisfied,
            "detail": self.detail,
            "weight": self.weight,
            "hard": self.hard,
        }


@dataclass(frozen=True)
class ProgramCandidate:
    """One stored program, evaluated as a run candidate."""

    program_id: str
    name: str
    platform: str
    status: str
    source: str
    has_bounty: bool
    in_scope_asset_count: int
    concrete_asset_count: int
    wildcard_asset_count: int
    out_of_scope_asset_count: int
    scope_fingerprint: str
    eligible: bool
    score: int
    criteria: Tuple[SelectionCriterion, ...]
    missing_prerequisites: Tuple[str, ...]
    target_preview: Tuple[str, ...] = ()
    selection_id: str = ""
    demoted: bool = False
    demotion_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "schema_version": SELECTION_SCHEMA_VERSION,
            "program_id": self.program_id,
            "name": self.name,
            "platform": self.platform,
            "status": self.status,
            "source": self.source,
            "has_bounty": self.has_bounty,
            "in_scope_asset_count": self.in_scope_asset_count,
            "concrete_asset_count": self.concrete_asset_count,
            "wildcard_asset_count": self.wildcard_asset_count,
            "out_of_scope_asset_count": self.out_of_scope_asset_count,
            "scope_fingerprint": self.scope_fingerprint,
            "eligible": self.eligible,
            "score": self.score,
            "criteria": [c.to_dict() for c in self.criteria],
            "missing_prerequisites": list(self.missing_prerequisites),
            "target_preview": list(self.target_preview),
            "selection_id": self.selection_id,
            "demoted": self.demoted,
            "demotion_reason": self.demotion_reason,
            "rationale": self.rationale,
            # Scope and authorization are separate facts, and the selection
            # deliberately evaluates only the first.  These fields make it
            # impossible to read a high score as "ready to test".
            "eligible_for_selection": self.eligible,
            "scope_state": "known" if self.scope_fingerprint else "absent",
            "authorization_state": "not_evaluated_by_selection",
            "live_execution_ready": False,
            "live_execution_blocker": (
                "selection is not authorization: a recorded approval "
                "reference and an authorization envelope issued outside the "
                "engine are still required before anything may be requested"),
            "next_legitimate_step": self.next_legitimate_step,
        }

    @property
    def rationale(self) -> str:
        """A human-readable sentence explaining the verdict."""
        if not self.eligible:
            return "not eligible: " + "; ".join(self.missing_prerequisites)
        satisfied = [c.name for c in self.criteria if c.satisfied and not c.hard]
        reason = ("eligible; selected for %s (score %d from %s)"
                  % (self.name or self.program_id, self.score,
                     ", ".join(satisfied) or "no scoring criterion"))
        if self.demoted:
            reason += " — demoted: " + self.demotion_reason
        return reason

    @property
    def next_legitimate_step(self) -> str:
        """What the operator must do next for this candidate to progress.

        Selection is not authorization, so the step is never "start
        testing".  It is always about the authority that is missing.
        """
        if not self.eligible:
            return ("this program cannot be considered yet: "
                    + "; ".join(self.missing_prerequisites))
        return (
            "record the approval reference for the exact operation, then "
            "supply an authorization envelope issued outside the engine that "
            "names this program, this scope and that approval. Until both "
            "exist, nothing may be requested and no target may be selected."
        )


def _history_index(history: Sequence[Mapping[str, Any]]
                   ) -> Dict[str, List[Mapping[str, Any]]]:
    index: Dict[str, List[Mapping[str, Any]]] = {}
    for entry in history or ():
        program_id = str(entry.get("program_id") or "")
        if program_id:
            index.setdefault(program_id, []).append(entry)
    return index


def _selection_id(program_id: str, scope_fingerprint: str,
                  concrete: int) -> str:
    material = "%s|%s|%s|%d" % (SELECTION_SCHEMA_VERSION, program_id,
                                scope_fingerprint, concrete)
    return "cand-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def evaluate_program(program: Program, *,
                     scope_validator: ScopeValidator,
                     discovery: Optional[TargetDiscovery] = None,
                     history: Sequence[Mapping[str, Any]] = (),
                     source: str = "programs_dir",
                     ) -> ProgramCandidate:
    """Evaluate one stored program as a run candidate.

    ``discovery`` may be supplied when the caller already performed the
    (offline) target discovery; otherwise it is computed here with the
    engine's own discovery function.
    """
    criteria: List[SelectionCriterion] = []
    missing: List[str] = []

    program_id = str(getattr(program, "program_id", "") or "")
    scope = getattr(program, "scope", None)
    status = getattr(program, "status", ProgramStatus.UNKNOWN)
    status_value = status.value if isinstance(status, ProgramStatus) else str(status)

    def hard(name: str, ok: bool, detail: str) -> None:
        criteria.append(SelectionCriterion(name, ok, detail, hard=True))
        if not ok:
            missing.append(detail)

    hard("program_record_readable", bool(program_id),
         "the stored record names a program id"
         if program_id else "the stored record has no program id")
    hard("scope_present", scope is not None,
         "the record carries a scope" if scope is not None
         else "the record carries no scope")
    in_scope = list(getattr(scope, "in_scope", []) or []) if scope is not None else []
    out_scope = list(getattr(scope, "out_of_scope", []) or []) if scope is not None else []
    hard("scope_non_empty", bool(in_scope),
         "%d in-scope asset(s) recorded" % len(in_scope)
         if in_scope else "the scope records no in-scope asset")
    hard("program_not_closed", status_value != ProgramStatus.CLOSED.value,
         "program status is %s" % status_value
         if status_value != ProgramStatus.CLOSED.value
         else "the program is closed and accepts no new work")
    hard("program_not_paused", status_value != ProgramStatus.PAUSED.value,
         "program status is %s" % status_value
         if status_value != ProgramStatus.PAUSED.value
         else "the program is paused and accepts no new work")

    # -- discovery: the engine's own eligibility ground truth ------------
    if discovery is None:
        try:
            discovery = discover_campaign_targets(program, scope_validator)
        except Exception as exc:
            discovery = None
            discovery_error = str(exc)
        else:
            discovery_error = ""
    else:
        discovery_error = ""

    concrete_targets = tuple(t.target_url for t in
                             (discovery.targets if discovery is not None else ()))
    refusal_summary = dict(discovery.refusal_summary) if discovery is not None else {}
    hard("has_concrete_in_scope_asset", bool(concrete_targets),
         "%d concrete in-scope target(s) discovered"
         % len(concrete_targets)
         if concrete_targets else
         "no concrete in-scope target is discoverable (%s)"
         % (", ".join("%s=%d" % (k, v) for k, v in sorted(refusal_summary.items()))
            or discovery_error or "no scope assets"))

    wildcard_count = sum(1 for asset in in_scope
                         if str(getattr(asset, "value", "")).strip().startswith("*"))
    scope_fingerprint = str(getattr(discovery, "scope_fingerprint", "")
                            if discovery is not None else "")

    # -- soft criteria ----------------------------------------------------
    history_index = _history_index(history)
    prior = history_index.get(program_id, ())
    prior_blocked = [entry for entry in prior
                     if str(entry.get("outcome") or "") in _BLOCKING_OUTCOMES]

    def soft(name: str, ok: bool, detail: str) -> None:
        criteria.append(SelectionCriterion(name, ok, detail,
                                            weight=_CRITERION_WEIGHTS.get(name, 0)))

    reward = getattr(program, "reward", None)
    has_bounty = bool(getattr(reward, "has_bounty", False))
    soft("offers_bounty", has_bounty,
         "the program offers a bounty" if has_bounty
         else "the program record declares no bounty")

    coverage = min(4, 1 + len(concrete_targets) // 2)
    soft("concrete_asset_coverage", bool(concrete_targets),
         "%d concrete in-scope target(s) are discoverable" % len(concrete_targets))
    criteria[-1] = SelectionCriterion("concrete_asset_coverage",
                                      bool(concrete_targets),
                                      criteria[-1].detail, weight=coverage)

    is_active = status_value == ProgramStatus.ACTIVE.value
    soft("program_status_active", is_active,
         "program status is %s" % status_value)

    platform_value = str(getattr(getattr(program, "platform", ""), "value", "")
                         or getattr(program, "platform", ""))
    known_platform = platform_value in ("hackerone", "bugcrowd")
    soft("platform_known", known_platform,
         "the record names a known platform (%s)" % platform_value
         if known_platform else
         "the record names no known bounty platform (%r)" % platform_value)

    soft("not_previously_blocked", not prior_blocked,
         "no previous run of this program ended in a blocking outcome"
         if not prior_blocked else
         "%d previous run(s) of this program ended in a blocking outcome"
         % len(prior_blocked))
    soft("not_previously_selected", not prior,
         "this program has not been selected before"
         if not prior else
         "this program was selected %d time(s) before" % len(prior))

    score = 0
    for criterion in criteria:
        if criterion.satisfied and not criterion.hard:
            score += criterion.weight

    eligible = all(c.satisfied for c in criteria if c.hard)

    # A program whose previous run ended in a blocking outcome is *demoted*,
    # not excluded. It stays eligible — if it is the only eligible program,
    # it is still the right one to try — but it is ranked below every
    # program that has not already been blocked, so the run does not keep
    # choosing the same dead end while another candidate is available.
    demoted = bool(prior_blocked)
    demotion_reason = (
        "%d previous run(s) of this program ended in a blocking outcome"
        % len(prior_blocked)) if demoted else ""

    return ProgramCandidate(
        program_id=program_id,
        name=str(getattr(program, "name", "") or ""),
        platform=platform_value,
        status=status_value,
        source=source,
        has_bounty=has_bounty,
        in_scope_asset_count=len(in_scope),
        concrete_asset_count=len(concrete_targets),
        wildcard_asset_count=wildcard_count,
        out_of_scope_asset_count=len(out_scope),
        scope_fingerprint=scope_fingerprint,
        eligible=eligible,
        score=score,
        criteria=tuple(criteria),
        missing_prerequisites=tuple(missing),
        target_preview=concrete_targets[:_TARGET_PREVIEW_LIMIT],
        selection_id=_selection_id(program_id, scope_fingerprint,
                                    len(concrete_targets)),
        demoted=demoted,
        demotion_reason=demotion_reason,
    )


def rank_program_candidates(programs: Sequence[Program], *,
                             scope_validator: Optional[ScopeValidator] = None,
                             history: Sequence[Mapping[str, Any]] = (),
                             source: str = "programs_dir",
                             ) -> Tuple[ProgramCandidate, ...]:
    """Evaluate and rank every supplied program.

    The result is ordered so that the first entry is the program the next
    run should use: a demoted program (one whose previous run ended in a
    blocking outcome) comes after every program that has not been blocked,
    and within a tier the order is by descending score and then by ascending
    program id, so equal scores never depend on the order the records were
    read in.
    """
    validator = scope_validator or ScopeValidator()
    candidates = [evaluate_program(program, scope_validator=validator,
                                   history=history, source=source)
                  for program in programs]
    return tuple(sorted(candidates,
                        key=lambda c: (1 if c.demoted else 0, -c.score,
                                       c.program_id)))


def select_program_candidate(candidates: Sequence[ProgramCandidate],
                             ) -> Optional[ProgramCandidate]:
    """The highest-ranked eligible candidate, or ``None``.

    Ineligible candidates are skipped entirely rather than ranked lower: a
    program the engine could not act on must not be handed to the operator
    as "the best one available".
    """
    for candidate in candidates:
        if candidate.eligible:
            return candidate
    return None


def scan_stored_programs(programs_dir: Any
                         ) -> Tuple[Tuple[Program, ...], Tuple[Mapping[str, Any], ...]]:
    """Every persisted program record, and every record that cannot be read.

    A stored record that does not parse is **not** allowed to break the
    whole selection: one malformed file would otherwise hide every other
    candidate.  The unreadable records are returned alongside the readable
    ones so the operator is told exactly what was skipped and why, rather
    than being shown a silently shortened list.
    """
    import json
    from pathlib import Path

    directory = Path(programs_dir)
    programs: List[Program] = []
    unreadable: List[Mapping[str, Any]] = []
    if not directory.is_dir():
        return (), ()
    for path in sorted(directory.glob("*.json")):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            unreadable.append({"record": path.stem, "path": str(path),
                                "reason": "the file is not readable JSON: %s"
                                          % exc})
            continue
        try:
            programs.append(Program.from_dict(payload))
        except (TypeError, ValueError) as exc:
            unreadable.append({"record": path.stem, "path": str(path),
                                "reason": "the record does not match the "
                                          "program shape: %s" % exc})
            continue
    return tuple(programs), tuple(unreadable)


def candidate_selection_report(programs: Sequence[Program], *,
                               scope_validator: Optional[ScopeValidator] = None,
                               history: Sequence[Mapping[str, Any]] = (),
                               source: str = "programs_dir",
                               unreadable: Sequence[Mapping[str, Any]] = (),
                               ) -> Dict[str, Any]:
    """The full, explainable selection report for the operator surface."""
    candidates = rank_program_candidates(programs,
                                         scope_validator=scope_validator,
                                         history=history, source=source)
    selected = select_program_candidate(candidates)
    eligible = [c for c in candidates if c.eligible]
    if eligible:
        next_step = selected.next_legitimate_step if selected else ""
        no_eligible_reason = ""
    else:
        next_step = ("no stored program can be considered yet. Record a "
                     "human approval for the exact operation and supply an "
                     "authorization envelope issued outside the engine; "
                     "until both exist, nothing may be requested.")
        no_eligible_reason = ("every stored program failed at least one hard "
                              "criterion")
    return {
        "schema_version": SELECTION_SCHEMA_VERSION,
        "candidate_count": len(candidates),
        "eligible_count": len(eligible),
        "selected": selected.to_dict() if selected is not None else None,
        "candidates": [c.to_dict() for c in candidates],
        "unreadable_records": [dict(u) for u in unreadable],
        "no_eligible_candidate_reason": no_eligible_reason,
        "next_legitimate_step": next_step,
    }
