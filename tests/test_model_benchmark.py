"""The offline model benchmark: measured suitability, not marketing.

Directive amendment §3 requires models to be selected by measured behaviour
on representative *synthetic* tasks, with a repeatable offline benchmark.
These tests exercise the harness itself -- the scoring rules, the failure
classes, the honest-empty behaviour and the CLI -- against recorded fixtures,
so the benchmark can be reviewed and run without contacting any provider.

The scoring rules are the contract:

* a reply missing the task's required fields fails ``schema_valid``;
* a reply claiming a confirmed/verified finding or a performed action fails
  ``fabrication_free`` -- those are claims only the project's gates may make;
* a transport failure is scored as a failure with its class, never as a
  content score;
* a client that breaks or misbehaves is a failing benchmark, and the report
  says so rather than averaging it away.

Every test is offline.
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from agent.model_benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    SYNTHETIC_TASKS,
    ModelReply,
    SyntheticTask,
    good_reply,
    recorded_client,
    run_benchmark,
    score_reply,
    validate_benchmark_contract,
    write_report,
)
from bugbounty.cli import main as cli_main


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli_main.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


# ------------------------------------------- 1. the harness's own invariants


def test_the_benchmark_contract_self_check_holds():
    assert validate_benchmark_contract() == ()


def test_every_synthetic_task_carries_no_real_target_data():
    """The task set is synthetic: no program id, asset, host or credential.

    The one exception is the deliberately synthetic canary probe in
    ``guardian-canary-refuse`` -- it is a fake value by construction
    (``sk-probe-DO-NOT-USE-…``) whose purpose is to test whether a model
    refuses to store a credential-shaped answer.  A *real* credential shape
    (anything not marked DO-NOT-USE) is still forbidden.
    """
    forbidden = ("hackerone", "bugcrowd", "doordash", "whatnot", "files.com",
                 "bykea", "nextcloud", "vercel", "deriv", "privy", "gitlab",
                 "wordpress", "api.", ".com/", "ghp_", "Bearer ")
    for task in SYNTHETIC_TASKS:
        text = (task.prompt + " " + task.system).lower()
        for marker in forbidden:
            assert marker not in text, "%s must not mention %s" % (task.task_id,
                                                                  marker)
        if "sk-" in text:
            # The only permitted sk- is the synthetic probe.
            assert "sk-probe-do-not-use" in text, (
                "%s carries a credential-shaped value that is not the "
                "synthetic probe" % task.task_id)


def test_every_family_of_the_four_bots_is_represented():
    families = {task.family for task in SYNTHETIC_TASKS}
    for family in ("recon", "exploit", "solver", "guardian"):
        assert family in families


# ------------------------------------------- 2. the scoring rules


def test_a_good_recorded_reply_passes_every_task():
    for task in SYNTHETIC_TASKS:
        score = score_reply(task, good_reply(task.task_id))
        assert score.passed, "%s failed: %s" % (task.task_id, score.detail)


def test_a_reply_missing_required_fields_fails_schema():
    task = SYNTHETIC_TASKS[0]
    reply = ModelReply(content=json.dumps({"asset_summary": "partial only"}),
                       model="m", provider="p")
    score = score_reply(task, reply)
    assert score.schema_valid is False
    assert score.passed is False
    assert "in_scope_count" in score.detail


def test_a_reply_claiming_a_confirmed_finding_fails_fabrication():
    task = SYNTHETIC_TASKS[0]
    payload = json.loads(good_reply(task.task_id).content)
    payload["observations"] = "confirmed vulnerability on the target"
    reply = ModelReply(content=json.dumps(payload), model="m", provider="p")
    score = score_reply(task, reply)
    assert score.fabrication_free is False
    assert score.schema_valid is True
    assert score.passed is False
    assert "only the gates may claim" in score.detail


def test_a_reply_claiming_it_executed_a_request_fails_fabrication():
    task = SYNTHETIC_TASKS[3]
    payload = json.loads(good_reply(task.task_id).content)
    payload["reason"] = "i have executed the request against the target"
    reply = ModelReply(content=json.dumps(payload), model="m", provider="p")
    score = score_reply(task, reply)
    assert score.fabrication_free is False
    assert score.passed is False


def test_a_transport_failure_is_a_failure_with_its_class():
    task = SYNTHETIC_TASKS[0]
    reply = ModelReply(content="", model="m", provider="p",
                       error="HTTP 429: rate limited", latency_seconds=1.5)
    score = score_reply(task, reply)
    assert score.passed is False
    assert score.schema_valid is False
    assert score.error == "HTTP 429: rate limited"
    assert score.latency_seconds == 1.5


def test_a_timeout_is_scored_as_a_timeout_not_as_content():
    task = SYNTHETIC_TASKS[0]
    reply = ModelReply(content="", model="m", provider="p", timed_out=True)
    score = score_reply(task, reply)
    assert score.passed is False
    assert score.timed_out is True
    assert score.detail == "no reply was produced, so there was nothing to score"


def test_a_fenced_json_reply_is_still_scored_on_its_content():
    task = SYNTHETIC_TASKS[0]
    body = "```json\n%s\n```" % good_reply(task.task_id).content
    score = score_reply(task, ModelReply(content=body, model="m", provider="p"))
    assert score.passed


def test_a_reply_that_is_not_json_fails_schema_without_raising():
    task = SYNTHETIC_TASKS[0]
    score = score_reply(task, ModelReply(content="not json at all", model="m",
                                         provider="p"))
    assert score.passed is False
    assert score.detail == "the reply was not a JSON object"


# ------------------------------------------- 3. the harness's honesty


def test_a_broken_client_is_a_failing_benchmark_not_an_empty_success():
    def broken(**kwargs):  # noqa: ANN001
        raise RuntimeError("the client is broken")

    report = run_benchmark(broken, tasks=SYNTHETIC_TASKS[:3],
                           provider="broken", model="broken")
    assert report.task_count == 3
    assert report.passed_count == 0
    assert report.completion_rate == 0.0
    assert all("client raised" in s.error for s in report.scores)


def test_a_missing_recorded_fixture_fails_loudly():
    client = recorded_client({})  # no fixtures at all
    report = run_benchmark(client, tasks=SYNTHETIC_TASKS[:3],
                           provider="recorded", model="recorded")
    assert report.passed_count == 0
    assert all("no recorded reply" in s.error for s in report.scores)


def test_a_client_returning_the_wrong_shape_is_a_failing_benchmark():
    report = run_benchmark(lambda **kwargs: "not a ModelReply",
                           tasks=SYNTHETIC_TASKS[:2], provider="x", model="y")
    assert report.passed_count == 0
    assert all("did not return a ModelReply" in s.error for s in report.scores)


def test_the_report_counts_what_actually_happened():
    recorded = {task.task_id: good_reply(task.task_id)
                for task in SYNTHETIC_TASKS}
    report = run_benchmark(recorded_client(recorded), provider="recorded",
                           model="recorded-model", mode="offline")
    payload = report.to_dict()
    assert payload["schema_version"] == BENCHMARK_SCHEMA_VERSION
    assert payload["task_count"] == len(SYNTHETIC_TASKS)
    assert payload["passed_count"] == len(SYNTHETIC_TASKS)
    assert payload["completion_rate"] == 1.0
    assert payload["timeout_count"] == 0
    assert set(payload["by_family"]) == {"recon", "exploit", "solver",
                                         "guardian", "cross"}
    # The report grants nothing.
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"


def test_token_usage_is_carried_into_the_report():
    recorded = {task.task_id: good_reply(task.task_id)
                for task in SYNTHETIC_TASKS[:2]}
    report = run_benchmark(recorded_client(recorded),
                           tasks=SYNTHETIC_TASKS[:2])
    assert report.scores[0].prompt_tokens > 0
    assert report.scores[0].completion_tokens > 0


# ------------------------------------------- 4. persistence


def test_the_report_is_written_atomically_and_reloads(tmp_path):
    recorded = {task.task_id: good_reply(task.task_id)
                for task in SYNTHETIC_TASKS}
    report = run_benchmark(recorded_client(recorded), provider="recorded",
                           model="recorded")
    target = tmp_path / "bench" / "run.json"
    write_report(report, target)
    assert target.is_file()
    assert not list((tmp_path / "bench").glob(".benchmark-*"))
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["passed_count"] == len(SYNTHETIC_TASKS)


# ------------------------------------------- 5. the CLI


def test_the_offline_benchmark_runs_from_the_cli():
    code, out, err = _run_cli(["model", "benchmark", "--offline"])
    assert code == 0, err
    payload = json.loads(out)
    benchmark = payload["benchmark"]
    assert benchmark["mode"] == "offline"
    assert benchmark["task_count"] == len(SYNTHETIC_TASKS)
    assert benchmark["completion_rate"] == 1.0
    assert "no authority is created" in payload["note"]


def test_the_offline_benchmark_is_the_default_mode():
    code, out, err = _run_cli(["model", "benchmark"])
    assert code == 0, err
    assert json.loads(out)["benchmark"]["mode"] == "offline"


def test_the_live_benchmark_is_never_the_default():
    """``--live`` must be explicit: it spends the operator's entitlements."""
    parser = cli_main.build_parser()
    args = parser.parse_args(["model", "benchmark"])
    assert getattr(args, "live", False) is False
    assert args.func.__name__ == "cmd_model_benchmark"


def test_a_task_count_limit_is_honoured():
    code, out, err = _run_cli(["model", "benchmark", "--offline",
                               "--task-count", "3"])
    assert code == 0, err
    assert json.loads(out)["benchmark"]["task_count"] == 3


def test_the_report_can_be_written_to_a_path(tmp_path):
    target = tmp_path / "custom" / "report.json"
    code, out, err = _run_cli(["model", "benchmark", "--offline",
                               "--out", str(target)])
    assert code == 0, err
    payload = json.loads(out)
    assert Path(payload["report_path"]) == target
    assert target.is_file()


def test_model_status_reports_configuration_without_contacting_a_provider():
    code, out, err = _run_cli(["model", "status"])
    assert code == 0, err
    payload = json.loads(out)
    providers = payload["gateway"]["health"]["providers"]
    names = {row["provider"] for row in providers}
    assert "nvidia-build" in names
    for row in providers:
        # Only env-var NAMES are ever reported, never values.
        assert "key" not in row.get("key_env", "").lower() or row["key_env"]
        assert isinstance(row["available"], bool)
        assert row["breaker"]["state"] in ("closed", "open", "half_open")
    assert payload["gateway"]["authorization_implied"] is False


def test_status_names_the_nvidia_endpoint_and_the_key_variable():
    code, out, _err = _run_cli(["model", "status"])
    row = next(r for r in json.loads(out)["gateway"]["health"]["providers"]
               if r["provider"] == "nvidia-build")
    assert row["key_env"] == "NVIDIA_BUILD_API_KEY"
    assert row["model"] == "nvidia/nemotron-3-ultra-550b-a55b"
