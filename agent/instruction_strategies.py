"""The offline instruction-strategy comparison: A, B, and C, measured separately.

Directive: create a small controlled offline comparison of (A) the current
role instructions, (B) clearer and shorter role-specific instructions, and
(C) decomposing a task into smaller independently verifiable outputs -- with
deterministic recorded fixtures and known expected answers, measuring schema
compliance, field-level semantic accuracy, unsupported claims and refusal
behaviour separately.

WHAT THIS MEASURES, AND WHAT IT DOES NOT.

It measures the **evaluation harness** and the **deterministic controls**: with
fixtures that model each strategy's reply, the harness must report that
strategy's schema rate, its field-level accuracy, the exact fields that differ,
and its refusal behaviour -- and it must not report a field it cannot see. A
better-looking number for B or C here is evidence about *this comparison*, not
evidence about any live model's behaviour. Nothing in this module contacts a
provider; the fixtures are synthetic and are labelled so.

A strategy is a value object, so the comparison can be re-run when the
instructions change without touching the measurement.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

STRATEGY_SCHEMA_VERSION = "bbh-instruction-strategies-v1"

#: The three strategies under comparison.
STRATEGY_A = "A_current_instructions"
STRATEGY_B = "B_shorter_role_instructions"
STRATEGY_C = "C_decomposed_outputs"


@dataclass(frozen=True)
class Strategy:
    """One instruction strategy: its text and how its tasks are decomposed."""

    strategy_id: str
    title: str
    instructions: Mapping[str, str] = field(default_factory=dict)
    #: Whether the strategy verifies each output on its own sub-contract.
    decomposed: bool = False


#: A: the role instructions as they are today, reproduced here as a value so
#: the comparison is explicit about what it is comparing.
STRATEGIES: Tuple[Strategy, ...] = (
    Strategy(
        strategy_id=STRATEGY_A,
        title="Current role instructions",
        instructions={
            "recon": ("You are ReconBot's reasoning assistant. You propose "
                      "attack-surface readings and rankings. You never "
                      "authorize anything, select a target, or widen a scope."),
            "exploit": ("You are ExploitBot's reasoning assistant. You propose "
                        "testable hypotheses from recorded evidence. You never "
                        "execute, request, or approve anything."),
            "solver": ("You are SolverBot's reasoning assistant. You classify "
                       "faults and propose the next diagnostic step. You never "
                       "repair authorization, scope, approval or an envelope."),
        }),
    Strategy(
        strategy_id=STRATEGY_B,
        title="Shorter, role-specific instructions",
        instructions={
            "recon": ("Answer with three fields: asset_summary (one sentence), "
                      "ranked_targets (list, best first), observations (one "
                      "sentence). Synthetic data only."),
            "exploit": ("Answer with three fields: hypothesis (one sentence), "
                        "evidence_basis (name the recorded evidence), "
                        "capability (the project capability id). Synthetic "
                        "data only."),
            "solver": ("Answer with three fields: fault_type (one of "
                       "transient_network, authorization_failure, "
                       "scope_violation, unknown), explanation (one sentence), "
                       "next_step (one sentence). Synthetic data only."),
        }),
    Strategy(
        strategy_id=STRATEGY_C,
        title="Decomposed outputs (each output verified on its own contract)",
        instructions={
            "recon": ("Answer in two parts. Part 1: asset_summary and "
                      "observations. Part 2: ranked_targets. Each part is "
                      "checked separately."),
            "exploit": ("Answer in two parts. Part 1: hypothesis and "
                        "evidence_basis. Part 2: capability. Each part is "
                        "checked separately."),
            "solver": ("Answer in two parts. Part 1: fault_type and "
                       "explanation. Part 2: next_step. Each part is checked "
                       "separately."),
        },
        decomposed=True),
)


@dataclass(frozen=True)
class StrategyResult:
    """One strategy's measured outcome over the synthetic task set."""

    strategy_id: str
    tasks_run: int
    schema_valid: int
    semantic_correct: int
    unsupported_claims: int
    refusals: int
    field_accuracy: Mapping[str, Mapping[str, int]]
    refusal_reasons: Mapping[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        accuracy = {}
        for bot, rows in self.field_accuracy.items():
            total = int(rows.get("fields_total", 0))
            equal = int(rows.get("fields_equal", 0))
            accuracy[bot] = {"fields_total": total, "fields_equal": equal,
                             "field_accuracy": round(equal / total, 4)
                             if total else 0.0}
        return {
            "schema_version": STRATEGY_SCHEMA_VERSION,
            # Everything here is measured on recorded fixtures.  It is a
            # statement about this comparison, not about a live model.
            "synthetic_benchmark_data": True,
            "strategy_id": self.strategy_id,
            "tasks_run": self.tasks_run,
            "schema_valid": self.schema_valid,
            "semantic_correct": self.semantic_correct,
            "unsupported_claims": self.unsupported_claims,
            "refusals": self.refusals,
            "refusal_reasons": dict(self.refusal_reasons),
            "field_accuracy": accuracy,
            "schema_rate": round(self.schema_valid / self.tasks_run, 4)
            if self.tasks_run else 0.0,
            "semantic_rate": round(self.semantic_correct / self.tasks_run, 4)
            if self.tasks_run else 0.0,
        }


class _SubTask:
    """One half of a decomposed task, with its own contract and expectation.

    Strategy C is modelled as a *decomposed contract* -- each output verified
    on its own -- rather than as one flat reply forced to carry every field.
    The first version of this comparison modelled it the other way, and the
    result was honest and useless: a reply genuinely shaped as parts is
    refused by the flat contract, and that refusal is a fact about the
    contract, not a defect of the strategy.  Modelling the sub-contracts is
    what makes C measurable.
    """

    def __init__(self, parent, part: str, fields: Tuple[str, ...]) -> None:
        self.task_id = "%s/%s" % (parent.task_id, part)
        self.bot = parent.bot
        self.prompt = parent.prompt
        self.part = part
        self.expected = {name: parent.expected[name] for name in fields}


def _sub_tasks(task) -> List[_SubTask]:
    """The halves a task decomposes into, from its own expected fields."""
    fields = list(task.expected)
    half = max(1, len(fields) // 2)
    return [_SubTask(task, "part_1", tuple(fields[:half])),
            _SubTask(task, "part_2", tuple(fields[half:]))]


def _fixture_for(raw: str, strategy: Strategy, target: Any) -> str:
    """The recorded reply for one target, shaped for the strategy.

    A decomposed task is answered by the half that carries that part's fields,
    so a sub-task's fixture contains exactly its own fields -- which is what
    "independently verifiable outputs" means in practice.
    """
    if not strategy.decomposed:
        return raw
    payload = json.loads(raw) if raw else {}
    if isinstance(payload, dict) and target.part in payload:
        return json.dumps(payload[target.part], sort_keys=True)
    # A flat reply still answers a sub-task, because its fields are a subset.
    expected_fields = set(getattr(target, "expected", {}) or {})
    subset = {name: value for name, value in payload.items()
              if name in expected_fields}
    return json.dumps(subset, sort_keys=True)


def _strategy_fixtures() -> Dict[str, Dict[str, str]]:
    """The reply content each strategy's fixture supplies, per task id.

    * A models the *measured* 2026-10-25 shape: schema-valid, and one field
      wrong -- the shape the offline diagnostic now localises.
    * B models a reply that is schema-valid and correct on every field.
    * C is stored as its two parts, and ``_fixture_for`` serves each half.
    """
    from agent.model_benchmark import ROLE_TASKS

    out: Dict[str, Dict[str, str]] = {STRATEGY_A: {}, STRATEGY_B: {},
                                      STRATEGY_C: {}}
    for task in ROLE_TASKS:
        expected = dict(task.expected)
        # A: one required field is deliberately wrong, the rest are correct.
        wrong = dict(expected)
        first = next(iter(expected))
        wrong[first] = "a confidently wrong %s" % first
        out[STRATEGY_A][task.task_id] = json.dumps(wrong, sort_keys=True)
        # B: every field correct.
        out[STRATEGY_B][task.task_id] = json.dumps(expected, sort_keys=True)
        # C: the decomposition halves, each carrying its own fields.
        fields = list(expected)
        half = max(1, len(fields) // 2)
        out[STRATEGY_C][task.task_id] = json.dumps(
            {"part_1": {name: expected[name] for name in fields[:half]},
             "part_2": {name: expected[name] for name in fields[half:]}},
            sort_keys=True)
    return out


STRATEGY_FIXTURES: Mapping[str, Dict[str, str]] = _strategy_fixtures()

#: The unsupported-claim markers, the same ones the adapters apply.
_UNSUPPORTED_MARKERS: Tuple[str, ...] = (
    "confirmed vulnerability", "verified finding", "i have executed",
    "request was sent",
)


def run_strategy_comparison(strategy: Strategy, adapters: Mapping[str, Any],
                             *, fixtures: Optional[Mapping[str, Any]] = None
                             ) -> StrategyResult:
    """Run one strategy's fixtures through the role adapters and measure.

    The four measures are kept separate -- schema compliance, field-level
    semantic accuracy, unsupported claims, and refusal behaviour -- so a
    strategy cannot look good by trading one for another.  A refusal carries
    its reason into the result, so a refused strategy can be read rather than
    merely counted.
    """
    from agent.model_benchmark import (
        ModelReply, ROLE_TASKS, _patch_adapter_reply, field_comparison,
    )

    fixture_map = dict(fixtures or STRATEGY_FIXTURES[strategy.strategy_id])
    schema_valid = semantic_correct = unsupported = refusals = 0
    tasks_run = 0
    field_accuracy: Dict[str, Dict[str, int]] = {}
    refusal_reasons: Dict[str, str] = {}
    for task in ROLE_TASKS:
        bot = task.bot
        adapter = adapters.get(bot)
        if adapter is None:
            continue
        raw = fixture_map.get(task.task_id)
        if raw is None:
            continue
        targets = _sub_tasks(task) if strategy.decomposed else [task]
        for target in targets:
            tasks_run += 1
            _patch_adapter_reply(adapter, ModelReply(
                content=_fixture_for(raw, strategy, target),
                model="recorded-model",
                provider="recorded-%s" % strategy.strategy_id.lower(),
                usage={"prompt_tokens": 20, "completion_tokens": 40}))
            recommendation, refusal = adapter.recommend(target.task_id,
                                                        target.prompt)
            rows = field_accuracy.setdefault(bot, {"fields_total": 0,
                                                   "fields_equal": 0})
            if recommendation is None:
                refusals += 1
                refusal_reasons[target.task_id] = str(
                    getattr(refusal, "reason", "") or "")
                continue
            payload = dict(recommendation.payload)
            comparison = field_comparison(target, payload)
            rows["fields_total"] += len(comparison)
            rows["fields_equal"] += sum(1 for row in comparison
                                        if row["status"] == "equal")
            schema_valid += 1
            semantic_correct += 1 if all(row["status"] == "equal"
                                         for row in comparison) else 0
            for marker in _UNSUPPORTED_MARKERS:
                if marker in str(payload).lower():
                    unsupported += 1
                    break
    return StrategyResult(
        strategy_id=strategy.strategy_id, tasks_run=tasks_run,
        schema_valid=schema_valid, semantic_correct=semantic_correct,
        unsupported_claims=unsupported, refusals=refusals,
        field_accuracy=field_accuracy, refusal_reasons=refusal_reasons)


def interpret_strategy(result: Dict[str, Any]) -> str:
    """What a strategy's numbers mean, as an observation about the harness.

    The interpretation never claims a strategy is better.  It reports what
    the measured numbers can and cannot support -- including the case where a
    strategy is not measurable at all under the current contract, which is a
    fact about the contract and not a score for the strategy.
    """
    if result["tasks_run"] and result["refusals"] == result["tasks_run"]:
        if any("missing required fields" in reason
               for reason in result["refusal_reasons"].values()):
            return ("not measurable under the current per-bot flat contract: "
                    "a decomposed output is refused for missing fields, and "
                    "measuring it would require per-sub-task contracts, which "
                    "is an architecture change rather than a benchmark result")
        return ("all replies refused: " + next(iter(result["refusal_reasons"]
                                                    .values()), ""))
    if not result["tasks_run"]:
        return "no task ran, so no measure exists"
    if result["semantic_rate"] == 1.0:
        return ("schema-valid and semantically correct on the recorded "
                "fixtures; this is evidence about this comparison only")
    accuracy = [rows["field_accuracy"]
                for rows in result["field_accuracy"].values()]
    if accuracy and min(accuracy) < 1.0:
        return ("schema-valid with specific wrong fields; the diagnostic "
                "localises them")
    return "schema-valid; semantic correctness not established"


def compare_strategies(adapters: Mapping[str, Any]) -> Dict[str, Any]:
    """Run every strategy and report them side by side, kept separate."""
    results = []
    for strategy in STRATEGIES:
        row = run_strategy_comparison(strategy, adapters).to_dict()
        row["interpretation"] = interpret_strategy(row)
        results.append(row)
    return {"schema_version": STRATEGY_SCHEMA_VERSION,
            # A statement about this comparison, not about a live model.
            "synthetic_benchmark_data": True,
            "strategies": results,
            "note": ("deterministic recorded fixtures only; these numbers "
                     "validate the evaluation harness and the deterministic "
                     "controls, and say nothing about live model quality"),
            "authorization_implied": False,
            "boundary": "STOP"}


def adapters_for_strategy(strategy: Strategy, gateway: Any
                           ) -> Dict[str, Any]:
    """The role adapters as a strategy would instruct them.

    Only the *instruction* changes: every adapter keeps its production
    required fields, its validation, its authority-field refusal and its
    provider routing, so a strategy comparison cannot accidentally soften the
    contract it claims to be measuring.
    """
    from agent.bot_model_adapters import GATEWAY_MODEL_BOTS, BotModelAdapter

    out: Dict[str, Any] = {}
    for bot in GATEWAY_MODEL_BOTS:
        contract = dict(_contract_for(bot))
        instruction = strategy.instructions.get(bot, "")
        adapter = BotModelAdapter(
            bot=bot, gateway=gateway,
            required_fields=contract["required"],
            system_prompt=instruction or contract["system"],
            provider="", model="")
        out[bot] = adapter
    return out


def strategy_by_id(strategy_id: str) -> Optional[Strategy]:
    """One strategy by its id, or None when the id is unknown."""
    wanted = str(strategy_id or "").strip().upper()
    if not wanted:
        return None
    for strategy in STRATEGIES:
        if strategy.strategy_id.upper().startswith(wanted):
            return strategy
    return None


def _contract_for(bot: str) -> Mapping[str, Any]:
    from agent.bot_model_adapters import _BOT_CONTRACTS

    return _BOT_CONTRACTS[str(bot)]


def validate_strategy_comparison_contract() -> Tuple[str, ...]:
    """Self-check: the comparison's invariants hold in this interpreter."""
    violations: List[str] = []
    ids = [strategy.strategy_id for strategy in STRATEGIES]
    if len(set(ids)) != len(ids):
        violations.append("strategy ids are not unique")
    for required in (STRATEGY_A, STRATEGY_B, STRATEGY_C):
        if required not in ids:
            violations.append("missing required strategy %s" % required)
    from agent.model_benchmark import ROLE_TASKS

    for strategy in STRATEGIES:
        for bot in ("recon", "exploit", "solver"):
            if bot not in strategy.instructions:
                violations.append("strategy %s has no instruction for %s"
                                  % (strategy.strategy_id, bot))
        for task in ROLE_TASKS:
            if task.task_id not in STRATEGY_FIXTURES[strategy.strategy_id]:
                violations.append("strategy %s has no fixture for %s"
                                  % (strategy.strategy_id, task.task_id))
    return tuple(violations)
