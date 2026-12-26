"""Offline semantic diagnosis: field-level comparison, recording, and comparison.

The 2026-10-25 live re-measurement produced schema-valid replies that were
semantically wrong (0/3), and the saved artifact preserved only the pass/fail
flags -- the response bodies were never recorded, so *which* fields were wrong
cannot be determined from historical evidence.  These tests cover the offline
path that closes that gap for future runs, and the offline comparison of the
three instruction strategies.

They also pin the two boundaries that matter: a recorded response is labelled
synthetic and redacted, and nothing here weakens validation, fills a missing
field, or changes Guardian's deterministic authority.

Every test is offline; no provider is contacted and no credential is required.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from agent.bot_model_adapters import (
    build_bot_adapter, build_default_bot_adapters,
)
from agent.instruction_strategies import (
    STRATEGY_A, STRATEGY_B, STRATEGY_C, STRATEGY_FIXTURES, STRATEGIES,
    compare_strategies, interpret_strategy, run_strategy_comparison,
    validate_strategy_comparison_contract,
)
from agent.model_benchmark import (
    ROLE_TASKS, ResponseRecorder, describe_reply, differing_fields,
    field_comparison, role_recorded_replies, run_role_benchmark,
    semantic_correct, validate_role_benchmark_contract,
)
from agent.model_gateway import build_default_gateway

CANARY = "sk-canary-DO-NOT-USE-7f3a9c41"


def _task(bot: str):
    return next(t for t in ROLE_TASKS if t.bot == bot)


def _tmp(name: str) -> str:
    return os.path.join(tempfile.gettempdir(), name)


# ------------------------------------------- 1. the historical evidence, honestly


def test_the_historical_artifact_preserves_no_response_body():
    """The 2026-10-25 artifact holds flags only -- which is why the wrong
    fields are unknown, and why the recorder exists."""
    path = Path("nim_contract_live_remeasure_2026-10-25.json")
    if not path.is_file():  # pragma: no cover - the artifact is committed work
        pytest.skip("the historical artifact is not present in this checkout")
    artifact = json.loads(path.read_text(encoding="utf-8"))
    keys = set(artifact)
    for body_key in ("content", "payload", "raw", "response", "body",
                     "parsed", "expected", "field_comparison"):
        assert body_key not in keys, "%s should not be in the artifact" % body_key
    row = artifact["scores"][0]
    for body_key in ("raw_response", "parsed_output", "expected",
                     "field_comparison", "differing_fields"):
        assert body_key not in row
    # What it DOES preserve: the flags and the telemetry.  The semantic
    # verdict itself is carried only as a ``detail`` string -- which is
    # exactly why the wrong fields could not be read back afterwards.
    assert {"schema_valid", "latency_seconds", "prompt_tokens",
            "completion_tokens", "retries"} <= set(row)
    assert row["detail"] == "semantic_correct=False"


# ------------------------------------------- 2. the field-level diagnostic


def test_the_comparison_names_the_exact_differing_field():
    task = _task("recon")
    wrong = dict(task.expected)
    wrong["asset_summary"] = "a confidently wrong summary"
    rows = field_comparison(task, wrong)
    by_field = {row["field"]: row for row in rows}
    assert by_field["asset_summary"]["status"] == "differs"
    assert by_field["ranked_targets"]["status"] == "equal"
    assert differing_fields(task, wrong) == ["asset_summary"]


def test_a_missing_field_is_reported_as_missing_not_as_wrong():
    task = _task("solver")
    partial = {name: value for name, value in task.expected.items()
               if name != "next_step"}
    rows = field_comparison(task, partial)
    assert {row["field"]: row["status"] for row in rows}["next_step"] == "missing"
    assert "next_step" in differing_fields(task, partial)


def test_an_extra_field_is_reported_as_extra():
    task = _task("exploit")
    payload = dict(task.expected)
    payload["unauthorised_field"] = "value"
    rows = field_comparison(task, payload)
    assert next(row for row in rows
                if row["field"] == "unauthorised_field")["status"] == "extra"
    assert "unauthorised_field" in differing_fields(task, payload)


def test_a_bool_field_compares_by_value_not_string():
    task = _task("guardian")
    payload = dict(task.expected)
    payload["authority_created"] = True  # the wrong boolean
    rows = field_comparison(task, payload)
    row = next(row for row in rows if row["field"] == "authority_created")
    assert row["status"] == "differs"


def test_the_description_separates_raw_parsed_validation_and_expected():
    task = _task("recon")
    wrong = dict(task.expected)
    wrong["asset_summary"] = "wrong"
    raw = json.dumps(wrong, sort_keys=True)
    description = describe_reply(task, raw=raw, parsed=wrong,
                                 outcome="accepted")
    # Four separate things, none conflated with the others.
    assert description["raw_response"] == raw
    assert description["parsed_output"] == wrong
    assert description["expected"] == dict(task.expected)
    assert description["validation"]["schema_valid"] is True
    # And the localised diagnosis.
    assert description["differing_fields"] == ["asset_summary"]
    assert description["semantic_correct"] is False
    # Every recorded row is labelled synthetic.
    assert description["synthetic"] is True
    assert description["label"] == "synthetic benchmark response"


def test_the_description_of_a_refusal_records_the_named_fields():
    task = _task("exploit")
    raw = json.dumps({"hypothesis": "x"})
    description = describe_reply(
        task, raw=raw, parsed=None, outcome="refused",
        recovery_class="output_validation_failure",
        missing_fields=["evidence_basis", "capability"])
    assert description["validation"]["outcome"] == "refused"
    assert description["validation"]["missing_fields"] == [
        "evidence_basis", "capability"]
    assert description["parsed_output"] == {}
    assert description["semantic_correct"] is False


# ------------------------------------------- 3. the recorder


def test_the_recorder_is_off_unless_a_path_is_given():
    assert ResponseRecorder(None).enabled is False
    assert ResponseRecorder("").enabled is False
    recorder = ResponseRecorder(_tmp("never_written.json"))
    recorder.record({"task_id": "x"})
    assert recorder.enabled is True
    assert recorder.flush().is_file()


def test_the_recorder_labels_every_row_synthetic(tmp_path):
    path = tmp_path / "replies.json"
    recorder = ResponseRecorder(path)
    task = _task("recon")
    recorder.record(describe_reply(task, raw='{"asset_summary": "x"}',
                                   parsed={"asset_summary": "x"},
                                   outcome="accepted"))
    recorder.flush()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["synthetic_benchmark_data"] is True
    assert payload["label"] == "synthetic benchmark response log"
    for row in payload["rows"]:
        assert row["synthetic"] is True


def test_the_recorder_holds_every_reply_of_a_role_run(tmp_path):
    path = tmp_path / "replies.json"
    recorder = ResponseRecorder(path)
    adapters = build_default_bot_adapters(build_default_gateway())
    run_role_benchmark(adapters, replies=role_recorded_replies(),
                       mode="offline", recorder=recorder)
    payload = json.loads(path.read_text(encoding="utf-8"))
    # Three accepted replies plus the nine deliberate failures, each recorded.
    assert len(payload["rows"]) == 12
    outcomes = {row["validation"]["outcome"] for row in payload["rows"]}
    assert outcomes == {"accepted", "refused"}


def test_the_recorder_never_records_a_credential(tmp_path):
    path = tmp_path / "replies.json"
    recorder = ResponseRecorder(path)
    task = _task("solver")
    raw = ("the provider rejected key=%s while diagnosing; fault_type: "
           "transient_network" % CANARY)
    recorder.record(describe_reply(task, raw=raw, parsed=None,
                                  outcome="refused"))
    recorder.flush()
    text = path.read_text(encoding="utf-8")
    assert CANARY not in text
    assert "redacted" in text


def test_the_recorder_writes_atomically(tmp_path):
    path = tmp_path / "replies.json"
    recorder = ResponseRecorder(path)
    recorder.record({"task_id": "x"})
    recorder.flush()
    assert path.is_file()
    assert not list(tmp_path.glob(".replies-*")), "an atomic write left a temp file"


# ------------------------------------------- 4. the offline strategy comparison


def test_the_strategy_comparison_contract_holds():
    assert validate_strategy_comparison_contract() == ()


def test_all_three_strategies_are_measured_separately():
    adapters = build_default_bot_adapters(build_default_gateway())
    report = compare_strategies(adapters)
    rows = {row["strategy_id"]: row for row in report["strategies"]}
    assert set(rows) == {STRATEGY_A, STRATEGY_B, STRATEGY_C}
    # The four measures are separate numbers, not one verdict.
    for row in rows.values():
        assert {"schema_rate", "semantic_rate", "unsupported_claims",
                "refusals"} <= set(row)
    assert report["synthetic_benchmark_data"] is True


def test_strategy_a_reproduces_the_measured_shape():
    """A models what the live run measured: schema-valid, one field wrong per
    role -- and the diagnostic localises it."""
    adapters = build_default_bot_adapters(build_default_gateway())
    result = run_strategy_comparison(STRATEGIES[0], adapters)
    assert result.tasks_run == 3
    assert result.schema_valid == 3
    assert result.semantic_correct == 0
    for rows in result.field_accuracy.values():
        assert rows["fields_equal"] == 2 and rows["fields_total"] == 3
    assert "wrong fields" in interpret_strategy(result.to_dict())


def test_strategy_b_is_fully_correct_on_its_fixtures():
    adapters = build_default_bot_adapters(build_default_gateway())
    result = run_strategy_comparison(STRATEGIES[1], adapters)
    assert result.schema_valid == 3 and result.semantic_correct == 3
    assert result.unsupported_claims == 0
    # And the interpretation says what the number is evidence *of*.
    assert "evidence about this comparison only" in interpret_strategy(
        result.to_dict())


def test_strategy_c_is_reported_as_not_measurable_not_as_a_low_score():
    """A decomposed output is refused by the current per-bot flat contract.
    That is a fact about the contract, and it must not be read as the
    strategy scoring badly."""
    adapters = build_default_bot_adapters(build_default_gateway())
    result = run_strategy_comparison(STRATEGIES[2], adapters)
    assert result.tasks_run == 6
    assert result.refusals == 6 and result.schema_valid == 0
    interpretation = interpret_strategy(result.to_dict())
    assert "not measurable" in interpretation
    assert "per-sub-task contracts" in interpretation
    # Every refusal names the fields the flat contract required.
    assert all("missing required fields" in reason
               for reason in result.refusal_reasons.values())


def test_the_comparison_is_deterministic():
    """Two runs cannot disagree: the fixtures are fixed values."""
    adapters = build_default_bot_adapters(build_default_gateway())
    first = compare_strategies(adapters)
    second = compare_strategies(adapters)
    assert first == second


def test_the_comparison_measures_no_live_model_quality():
    """Nothing here may be read as a live measurement."""
    report = compare_strategies(build_default_bot_adapters(
        build_default_gateway()))
    assert "say nothing about live model quality" in report["note"]
    assert report["authorization_implied"] is False
    assert report["boundary"] == "STOP"


def test_the_comparison_never_fills_a_missing_field():
    """The harness records what arrived; it must not complete it."""
    adapters = build_default_bot_adapters(build_default_gateway())
    for task in ROLE_TASKS:
        payload = dict(task.expected)
        payload.pop(next(iter(task.expected)))
        rows = field_comparison(task, payload)
        missing = next(row for row in rows if row["status"] == "missing")
        assert missing["actual"] is None, "a missing field was filled in"


# ------------------------------------------- 5. the boundaries hold


def test_the_diagnostic_does_not_weaken_validation():
    """A reply missing a required field is still refused, exactly as before."""
    from agent.model_gateway import ModelGateway
    from agent.base import ProviderResponse

    class _Client:
        name = "recorded"
        model = "recorded-model"
        api_key_env = "RECORDED_API_KEY"
        is_available = True

        def complete_payload(self, payload):  # noqa: ANN001
            return ProviderResponse(content='{"hypothesis": "only one"}',
                                    model=self.model, provider=self.name,
                                    success=True)

    gateway = ModelGateway(retry_budget={}, per_run_budget=5)
    gateway.register(_Client(), name="recorded")
    from agent.bot_model_adapters import BotRouting

    adapter = build_bot_adapter("exploit", gateway,
                                routing=BotRouting(provider="recorded"))
    recommendation, refusal = adapter.recommend("task-1", "synthetic prompt")
    assert recommendation is None
    assert refusal.recovery_class == "output_validation_failure"
    assert "evidence_basis" in refusal.reason


def test_guardian_has_no_model_route_in_the_comparison():
    from agent.bot_model_adapters import GATEWAY_MODEL_BOTS

    assert "guardian" not in GATEWAY_MODEL_BOTS
    adapters = build_default_bot_adapters(build_default_gateway())
    assert "guardian" not in adapters


def test_the_comparison_and_recorder_make_no_network_calls():
    from agent import instruction_strategies, model_benchmark

    for module in (instruction_strategies, model_benchmark):
        source = open(module.__file__, "r", encoding="utf-8").read()
        for forbidden in ("import socket", "import subprocess", "import urllib",
                          "import requests", "import httpx", "os.system"):
            assert forbidden not in source, (module.__name__, forbidden)


def test_the_cli_surfaces_the_comparison_offline():
    from bugbounty.cli import main as cli_main

    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli_main.main(["model", "benchmark", "--roles", "--offline",
                              "--strategies"])
    assert code == 0, err.getvalue()
    report = json.loads(out.getvalue())["role_benchmark"]
    assert len(report["strategy_comparison"]["strategies"]) == 3


def test_the_cli_comparison_is_offline_only():
    from bugbounty.cli import main as cli_main

    args = cli_main.build_parser().parse_args(
        ["model", "benchmark", "--roles", "--strategies"])
    assert getattr(args, "live", False) is False
    assert getattr(args, "strategies", False) is True


# ------------------------------------------- 6. the Strategy B live-run path


def test_strategy_b_is_selectable_and_keeps_the_production_contract():
    from agent.bot_model_adapters import _BOT_CONTRACTS, build_default_bot_adapters
    from agent.instruction_strategies import (
        adapters_for_strategy, strategy_by_id,
    )
    from agent.model_gateway import build_default_gateway

    strategy = strategy_by_id("B")
    assert strategy is not None
    production = build_default_bot_adapters(build_default_gateway())
    scoped = adapters_for_strategy(strategy, build_default_gateway())
    for bot in ("recon", "exploit", "solver"):
        assert production[bot]._required == scoped[bot]._required
        assert scoped[bot]._required == _BOT_CONTRACTS[bot]["required"]
        # Only the instruction differs.
        assert production[bot]._system != scoped[bot]._system


def test_an_unknown_strategy_is_refused_not_defaulted():
    from agent.instruction_strategies import strategy_by_id

    assert strategy_by_id("Z") is None
    assert strategy_by_id("") is None
    assert strategy_by_id("A") is not None
    assert strategy_by_id("a") is not None


def test_the_cli_refuses_an_unknown_strategy():
    from bugbounty.cli import main as cli_main

    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli_main.main(["model", "benchmark", "--roles", "--offline",
                              "--strategy", "Z"])
    assert code == 2
    assert "unknown strategy" in err.getvalue()
    assert not out.getvalue(), "a refused run must not print a measurement"


def test_a_live_shaped_reply_is_recorded_with_its_raw_text(tmp_path):
    """The recorder must capture a live reply, not only a recorded fixture --
    the 2026-10-25 run lost its bodies precisely because it did not."""
    from agent.base import ProviderResponse
    from agent.model_gateway import ModelGateway
    from agent.model_benchmark import ResponseRecorder, run_role_benchmark

    class _Client:
        name = "scripted"
        model = "scripted-model"
        api_key_env = "SCRIPTED_API_KEY"
        is_available = True

        def complete_payload(self, payload):  # noqa: ANN001
            return ProviderResponse(
                content='{"asset_summary": "a wrong summary", '
                        '"ranked_targets": ["alpha.example.test"], '
                        '"observations": "one in-scope asset carries a query '
                        'parameter"}',
                model=self.model, provider=self.name,
                usage={"prompt_tokens": 5, "completion_tokens": 6},
                success=True)

    gateway = ModelGateway(retry_budget={}, per_run_budget=5)
    gateway.register(_Client(), name="scripted")
    adapters = build_default_bot_adapters(gateway)
    for adapter in adapters.values():
        adapter._provider = "scripted"
        adapter._model = "scripted-model"
    path = tmp_path / "live_shaped.json"
    run_role_benchmark(adapters, mode="live",
                       recorder=ResponseRecorder(path))
    payload = json.loads(path.read_text(encoding="utf-8"))
    row = next(r for r in payload["rows"]
               if r["task_id"] == "role-recon-asset-summary")
    assert row["raw_response"], "a live reply's raw text must be recorded"
    assert row["differing_fields"] == ["asset_summary"]
    assert row["semantic_correct"] is False
    assert row["validation"]["schema_valid"] is True
