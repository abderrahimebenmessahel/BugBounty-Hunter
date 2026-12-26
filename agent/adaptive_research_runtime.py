"""Adaptive research runtime — W3 at the scheduler's collaborator seams.

Integration layer for the adaptive research loop.  It implements no planner, no
ledger, no comparator and no chain rule: every decision and every refusal stays
with W3.  What it adds is the binding the Runtime Lead owes W3
(`W3_INTEGRATION_CONTRACT.md` §7):

1. **Ledger under the campaign's durable directory** — ``<campaign_dir>/hypotheses``,
   loaded/saved through ``HypothesisLedger`` and exposed by path so the campaign
   state projection can name it.
3. **Canonical `opfp-` binding before preparation** — the ONLY fingerprint used
   is ``agent.campaign_scheduler.operation_fingerprint``; no second format is
   computed here.
4. **Truthful rendering** — hypotheses with their reasons, the planner's
   ``considered`` rows and the chain's promotion blockers, instead of a bare
   status.
5. **Blocked rows route to the operator** with the precondition name and the
   missing authority — never to a request.

Invariants preserved (W3 §4): no request from this module; one outcome per
operation fingerprint; the ledger derives status (a caller cannot write
`supported`/`refuted`); no candidate below a demonstrated chain; model output
is never authority.

Offline.  No transport, no model call, no target contact.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple

ADAPTIVE_RUNTIME_SCHEMA_VERSION = "bbh-adaptive-research-runtime-v1"

#: W3's deterministic pack-classification -> ledger-outcome mapping (§2.3).
#: This is a total mapping of the five pack classifications plus the
#: no-execution case; a sixth outcome must not be invented.
_CLASSIFICATION_TO_OUTCOME = {
    "candidate_difference": "delta",
    "expected_behaviour": "same",
    "no_security_difference": "same",
    "inconclusive": "inconclusive",
    "invalid": "failed",
}

#: Classifications whose evidence ids are the compared observations.
_TWO_OBSERVATION_CLASSIFICATIONS = (
    "expected_behaviour", "no_security_difference", "inconclusive")


class AdaptiveRuntimeError(ValueError):
    """An integration precondition is not met.  Each raise names the rule."""

    __test__ = False  # a domain name, not a pytest test case


# ---------------------------------------------------------------------------
# Request 1 — the durable ledger
# ---------------------------------------------------------------------------


def ledger_path(campaign_dir: Path) -> Path:
    """Where the campaign's hypothesis ledger lives.  Named, never guessed."""
    return Path(campaign_dir) / "hypotheses"


def ledger_for(campaign_dir: Path) -> Any:
    """Load (or create) the campaign's ledger.  Delegates to W3."""
    from agent.hypothesis_ledger import HypothesisLedger
    return HypothesisLedger.load(ledger_path(campaign_dir))


def ledger_projection(campaign_dir: Path) -> Dict[str, Any]:
    """A read-only, secret-free projection for the campaign state view."""
    path = ledger_path(campaign_dir)
    ledger = ledger_for(campaign_dir)
    records = tuple(ledger.records())
    return {
        "schema_version": ADAPTIVE_RUNTIME_SCHEMA_VERSION,
        "path": str(path),
        "exists": path.exists(),
        "hypotheses": len(records),
        "executed_operations": len(tuple(ledger.executed_operations())),
    }


# ---------------------------------------------------------------------------
# Request 3 — the canonical fingerprint, and only it
# ---------------------------------------------------------------------------


def bind_operation_fingerprint(asset: str, action: Mapping[str, Any]) -> str:
    """The canonical ``opfp-`` for one action.  There is no second format."""
    from agent.campaign_scheduler import operation_fingerprint
    return operation_fingerprint(str(asset), dict(action))


def already_executed(campaign_dir: Path, operation_fingerprint: str) -> bool:
    """True when the ledger already holds an outcome for this exact operation.

    This is the restart guard: a consumed operation is never re-scheduled.
    """
    if not str(operation_fingerprint or "").strip():
        raise AdaptiveRuntimeError(
            "an executed-operation check needs the canonical opfp- value")
    try:
        return bool(ledger_for(campaign_dir).is_executed(str(operation_fingerprint)))
    except AttributeError:  # pragma: no cover - ledger keeps the API stable
        return str(operation_fingerprint) in tuple(
            ledger_for(campaign_dir).executed_operations())


# ---------------------------------------------------------------------------
# Planner selection and the blocked-row routing
# ---------------------------------------------------------------------------


def select_next(campaign_dir: Path, *, remaining_requests: int,
                program_id: str = "",
                capability_available: Optional[Callable[[str], bool]] = None,
                comparator_available: Optional[Callable[[str], bool]] = None
                ) -> Any:
    """Ask W3's planner for the next experiment proposal."""
    from agent.adaptive_planner import PlannerBudget, select_next_experiment
    ledger = ledger_for(campaign_dir)
    return select_next_experiment(
        ledger,
        budget=PlannerBudget(remaining_requests=int(remaining_requests)),
        program_id=str(program_id),
        capability_available=capability_available,
        comparator_available=comparator_available)


def _row_get(row: Any, name: str, default: Any = None) -> Any:
    if isinstance(row, Mapping):
        return row.get(name, default)
    return getattr(row, name, default)


def _enum_value(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _member(obj: Any, name: str, default: Any = None) -> Any:
    """Resolve a record member that may be a field, a property or a method.

    ``HypothesisRecord`` mixes the three (``status`` and
    ``missing_test_state`` are properties, ``blocking_preconditions`` is a
    zero-argument method).  Reading one uniformly avoids a silent
    ``method object is not iterable`` at a call site.
    """
    if obj is None:
        return default
    value = getattr(obj, name, default)
    if callable(value):
        try:
            return value()
        except TypeError:
            return default
    return value


def blocked_requests(campaign_dir: Path, decision: Any
                     ) -> Tuple[Dict[str, Any], ...]:
    """The rows the operator must be asked about, with the exact reason.

    Only ``blocked`` rows qualify: a row blocked because a precondition is
    ``False`` or ``None`` is a question for the operator (or for declared
    evidence) -- never a reason to send a request.  ``skipped`` rows are
    *decisions*, not questions, and are reported by
    :func:`considered_rows`.

    The planner's row names the hypothesis and the reason; the **ledger
    record** names the actual blocking precondition and any missing test
    state, so the operator is told which fact to supply rather than "blocked".
    """
    ledger = ledger_for(campaign_dir)
    out = []
    for row in getattr(decision, "considered", ()) or ():
        status = str(_row_get(row, "status", "") or "")
        if status != "blocked":
            continue
        hypothesis_id = str(_row_get(row, "hypothesis_id", "") or "")
        record = None
        if hypothesis_id:
            try:
                record = ledger.get(hypothesis_id)
            except (KeyError, ValueError):
                record = None
        preconditions = tuple(
            str(p) for p in (_member(record, "blocking_preconditions", ()) or ()))
        missing_state = tuple(
            str(p) for p in (_member(record, "missing_test_state", ()) or ()))
        out.append({
            "hypothesis_id": hypothesis_id,
            "capability_id": str(_row_get(row, "capability_id", "") or ""),
            "status": status,
            "reason": str(_row_get(row, "reason", "") or ""),
            "blocked_preconditions": preconditions,
            "missing_test_state": missing_state,
            "missing_authority": (preconditions[0] if preconditions
                                  else str(_row_get(row, "reason", "") or "")),
        })
    return tuple(out)


def considered_rows(decision: Any) -> Tuple[Dict[str, Any], ...]:
    """Every considered row and its real reason -- no score-only row."""
    out = []
    for row in getattr(decision, "considered", ()) or ():
        out.append({
            "hypothesis_id": str(_row_get(row, "hypothesis_id", "") or ""),
            "capability_id": str(_row_get(row, "capability_id", "") or ""),
            "strategy": str(_row_get(row, "strategy", "") or ""),
            "status": str(_row_get(row, "status", "") or ""),
            "reason": str(_row_get(row, "reason", "") or ""),
            "score": _row_get(row, "score", None),
        })
    return tuple(out)


# ---------------------------------------------------------------------------
# Request 3 (cont.) — grading a retained comparison
# ---------------------------------------------------------------------------


def grade_comparison(*, baseline: Mapping[str, Any],
                     variant: Mapping[str, Any],
                     control_baseline: Mapping[str, Any],
                     control_variant: Mapping[str, Any],
                     expectation: str,
                     context: Any = None) -> Any:
    """Delegate the comparison to W3's comparator pack."""
    from agent.comparison_registry import evaluate_comparison_pack
    return evaluate_comparison_pack(
        baseline=baseline, variant=variant,
        control_baseline=control_baseline, control_variant=control_variant,
        expectation=str(expectation), context=context)


def outcome_for_pack(pack: Any, *, evidence_ids: Iterable[str] = (),
                     operation_fingerprint: str = "", observed_epoch: int = 0,
                     comparator: str = "") -> Any:
    """Map a pack result onto exactly one ledger outcome (W3 §2.3 table).

    The mapping is total over the five pack classifications; the no-execution
    case is recorded by :func:`record_blocked`, not here.
    """
    from agent.hypothesis_ledger import OutcomeKind, OutcomeRecord

    classification = str(getattr(getattr(pack, "classification", None),
                                 "value", getattr(pack, "classification", "")))
    if classification not in _CLASSIFICATION_TO_OUTCOME:
        raise AdaptiveRuntimeError(
            "unknown pack classification %r; the ledger has exactly five "
            "outcomes (%r) and no sixth may be invented"
            % (classification, sorted(_CLASSIFICATION_TO_OUTCOME)))
    kind = _CLASSIFICATION_TO_OUTCOME[classification]

    ids: Tuple[str, ...] = tuple(str(i) for i in evidence_ids if str(i))
    if classification == "candidate_difference":
        reference = getattr(pack, "reference", None) or {}
        left = str(_row_get(reference, "left_evidence_id", "") or "")
        right = str(_row_get(reference, "right_evidence_id", "") or "")
        if left and right:
            ids = (left, right)
    elif classification in _TWO_OBSERVATION_CLASSIFICATIONS:
        pass  # the caller's observation ids are the right evidence
    elif classification in ("invalid", "failed"):
        ids = ()

    return OutcomeRecord(
        outcome=OutcomeKind(kind),
        evidence_ids=ids,
        operation_fingerprint=str(operation_fingerprint),
        comparator=str(comparator or getattr(pack, "comparator", "") or ""),
        observed_epoch=int(observed_epoch),
        reason=str(getattr(pack, "reason", "") or ""))


def record_outcome(campaign_dir: Path, hypothesis_id: str, outcome: Any) -> Dict[str, Any]:
    """Record exactly one outcome for one operation.  The ledger refuses dups."""
    ledger = ledger_for(campaign_dir)
    ledger.record_outcome(str(hypothesis_id), outcome)
    return {
        "schema_version": ADAPTIVE_RUNTIME_SCHEMA_VERSION,
        "hypothesis_id": str(hypothesis_id),
        "outcome": str(getattr(getattr(outcome, "outcome", None), "value",
                               getattr(outcome, "outcome", ""))),
        "operation_fingerprint": str(
            getattr(outcome, "operation_fingerprint", "") or ""),
        "recorded": True,
    }


def record_blocked(campaign_dir: Path, hypothesis_id: str, *,
                   operation_fingerprint: str = "",
                   reason: str = "") -> Dict[str, Any]:
    """Record a BLOCKED outcome: missing authority or test state, no request."""
    from agent.hypothesis_ledger import OutcomeKind, OutcomeRecord
    outcome = OutcomeRecord(
        outcome=OutcomeKind.BLOCKED, evidence_ids=(),
        operation_fingerprint=str(operation_fingerprint),
        comparator="", observed_epoch=0, reason=str(reason))
    return record_outcome(campaign_dir, hypothesis_id, outcome)


# ---------------------------------------------------------------------------
# Request 4 — truthful Studio rendering
# ---------------------------------------------------------------------------


def studio_projection(campaign_dir: Path) -> Dict[str, Any]:
    """Hypotheses with their real status and what each one still lacks.

    The status is the **ledger's own derived** property; this projection never
    re-derives it.  No evidence body, credential or source reference is
    carried.
    """
    ledger = ledger_for(campaign_dir)
    rows = []
    for record in ledger.records():
        rows.append({
            "hypothesis_id": str(_row_get(record, "hypothesis_id", "") or ""),
            "capability_id": str(_row_get(record, "capability_id", "") or ""),
            "status": _enum_value(_row_get(record, "status", "")),
            "claim": str(_row_get(record, "claim", "") or ""),
            "falsification_conditions": [
                str(c) for c in
                (_row_get(record, "falsification_conditions", ()) or ())],
            "blocking_preconditions": [
                str(p) for p in
                (_member(record, "blocking_preconditions", ()) or ())],
            "missing_test_state": [
                str(p) for p in
                (_member(record, "missing_test_state", ()) or ())],
            "outcomes": len(tuple(_row_get(record, "outcome_history", ()) or ())),
            "last_outcome": _enum_value(
                _row_get(record, "last_outcome", "")),
            "tested_operations": list(
                _row_get(record, "tested_operation_fingerprints", ()) or ()),
        })
    return {
        "schema_version": ADAPTIVE_RUNTIME_SCHEMA_VERSION,
        "path": str(ledger_path(campaign_dir)),
        "hypotheses": rows,
        "count": len(rows),
    }


def chain_projection(validation: Any) -> Dict[str, Any]:
    """A chain validation's real level, blockers and unresolved transitions.

    Promotion blockers live on ``ChainValidation`` (not on the comparator
    pack): a pack says what the comparison found, the chain says what still
    stops it being promoted.
    """
    blockers = [str(b) for b in
                (getattr(validation, "promotion_blockers", ()) or ())]
    unresolved = [str(t) for t in
                  (getattr(validation, "unresolved_transitions", ()) or ())]
    return {
        "schema_version": ADAPTIVE_RUNTIME_SCHEMA_VERSION,
        "level": _enum_value(getattr(validation, "level", "")),
        "finding_class": _enum_value(getattr(validation, "finding_class", "")),
        "promotion_blockers": blockers,
        "unresolved_transitions": unresolved,
        "reproduction_reference": str(
            getattr(validation, "reproduction_reference", "") or ""),
        "promotable": not blockers,
    }


def validate_adaptive_runtime() -> Tuple[str, ...]:
    """Self-check: the delegated entry points and the total mapping exist."""
    violations = []
    from agent import adaptive_planner as ap
    from agent import chain_validation as cv
    from agent import comparison_registry as cr
    from agent import hypothesis_ledger as hl
    from agent.campaign_scheduler import operation_fingerprint

    for module, names in ((hl, ("HypothesisLedger", "OutcomeKind",
                                "OutcomeRecord")),
                          (ap, ("select_next_experiment", "PlannerBudget")),
                          (cr, ("evaluate_comparison_pack", "ComparisonContext",
                                "PackClassification")),
                          (cv, ("validate_chain", "candidate_reference"))):
        for name in names:
            if not hasattr(module, name):
                violations.append("%s lacks %s" % (module.__name__, name))
    if len(_CLASSIFICATION_TO_OUTCOME) != 5:
        violations.append("the pack mapping must cover exactly five classes")
    if not callable(operation_fingerprint):
        violations.append("the canonical fingerprint is unavailable")
    return tuple(violations)
