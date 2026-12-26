"""`bbh model` — the model surfaces: benchmark and provider status.

Two subcommands, both offline by default:

* ``benchmark`` — run the synthetic task benchmark.  ``--offline`` (the
  default) replays recorded fixtures, so the harness is usable and testable
  without contacting any provider.  ``--live`` issues real provider calls and
  therefore requires an explicit flag: it spends the operator's hosted-endpoint
  entitlements, and it is never implied by the offline mode.
* ``status`` — the configured providers and their health, from configuration
  and the durable telemetry only.  No provider is contacted by this command.

Neither subcommand issues a request toward any bug-bounty target, creates an
authorization, or changes a campaign.  Provider keys are referenced by
environment-variable *name*; no value is read, printed, or written.
"""

from __future__ import annotations

import argparse
import json
import sys
import time


def cmd_model_benchmark(args: argparse.Namespace) -> int:
    """Run the synthetic-task benchmark and print the deterministic report."""
    from agent.model_benchmark import (
        ModelReply, SYNTHETIC_TASKS, good_reply, recorded_client,
        run_benchmark, write_report,
    )

    tasks = SYNTHETIC_TASKS
    if args.task_count and args.task_count < len(SYNTHETIC_TASKS):
        tasks = SYNTHETIC_TASKS[:max(1, args.task_count)]

    mode = "live" if args.live else "offline"
    # ONE shared request budget per invocation, handed to every gateway
    # this command builds -- so a role benchmark cannot multiply the
    # operator's cap by building a gateway per role.
    request_budget = _request_budget(args)
    if mode == "offline":
        recorded = {task.task_id: good_reply(task.task_id)
                    for task in tasks}
        client = recorded_client(recorded)
        provider = model = "recorded-fixture"
    else:
        # A live run goes through the gateway, which owns timeouts, bounded
        # retries, cancellation and the per-provider breaker.  When no
        # provider is configured, the run is refused rather than faked.
        from agent.disclosure_gate import BENCHMARK_POLICY
        from agent.model_gateway import GatewayUnavailable, build_default_gateway
        from agent.secret_redaction import redact_secrets

        try:
            # The benchmark's own disclosure policy: its tasks are synthetic,
            # so their content must survive the gate.  The campaign runtime
            # keeps the strict policy, and this change does not touch it --
            # before 2026-10-25 the strict gate was stripping the tasks' own
            # synthetic hosts, asking the model to summarise assets whose
            # names had been replaced.
            gateway = build_default_gateway(
                disclosure_policy=BENCHMARK_POLICY,
                shared_budget=request_budget)
        except GatewayUnavailable as exc:
            sys.stderr.write("Model benchmark refused: %s\n" % exc)
            return 2
        provider = args.provider or (gateway.providers()[0]
                                     if gateway.providers() else "")
        model = args.model or (gateway.model_for(provider)
                               if provider else "")

        def client(**kwargs):  # noqa: ANN001 - the harness's client protocol
            # The gateway returns its own reply shape; the harness scores a
            # ModelReply, so the conversion is explicit and lossless.
            reply = gateway.complete(provider=provider, model=model,
                                     prompt=kwargs["prompt"],
                                     system=kwargs.get("system", ""))
            return ModelReply(content=reply.content, model=reply.model,
                              provider=reply.provider, usage=dict(reply.usage),
                              latency_seconds=reply.latency_seconds,
                              retries=reply.retries)

    started = time.time()
    if getattr(args, "roles", False):
        # The role benchmark builds its own gateway over the SAME shared
        # budget: the budget is created once per invocation, so a benchmark
        # that attaches a gateway per role cannot multiply the operator's cap.
        return _run_role_benchmark(args, mode, request_budget)

    report = run_benchmark(client, tasks=tasks, provider=provider,
                           model=model, mode=mode)
    payload = {"schema_version": "bbh-model-benchmark-cli-v1",
               "benchmark": report.to_dict(),
               "wall_clock_seconds": round(time.time() - started, 3),
               "note": ("synthetic tasks only; no target data, no credentials, "
                        "and no authority is created by this run"
                        if mode == "offline" else
                        "synthetic tasks only, sent to %s/%s under the "
                        "operator-approved live run" % (provider, model))}
    if getattr(args, "out", ""):
        payload["report_path"] = str(write_report(report, args.out))
    sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=True,
                                allow_nan=False) + "\n")
    # A benchmark whose completion rate is zero is not a crash and not a
    # success: it is reported with exit 1 so a scheduling wrapper can see it.
    return 0 if report.completion_rate > 0 else 1


def cmd_model_status(args: argparse.Namespace) -> int:
    """Print the configured providers and the durable health summary."""
    from agent.model_gateway import build_default_gateway, gateway_status

    try:
        gateway = build_default_gateway()
    except Exception as exc:  # noqa: BLE001 - status must never crash
        sys.stderr.write("Provider status unavailable: %s\n" % exc)
        return 2
    try:
        from agent.bot_model_adapters import (
            GATEWAY_MODEL_BOTS, default_routing,
        )

        routing = default_routing()
    except Exception:  # noqa: BLE001 - routing is a status row, not a crash
        routing = {}
    payload = {"schema_version": "bbh-model-status-v1",
               "gateway": gateway_status(gateway),
               "roles": {bot: {"provider": routing[bot].provider,
                               "model": routing[bot].model}
                         for bot in GATEWAY_MODEL_BOTS if bot in routing},
               "note": ("health is read from configuration and durable "
                        "telemetry; this command contacts no provider and "
                        "prints no credential value -- only environment "
                        "variable names, which are configuration")}
    sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=True,
                                allow_nan=False) + "\n")
    return 0


def build_model_parser(subparsers) -> None:
    parser = subparsers.add_parser(
        "model",
        help="Model-provider surfaces: benchmark and status (offline by default)",
        description=(
            "Model-provider surfaces.\n\n"
            "  bbh model benchmark [--offline] [--live] [--task-count N] [--out PATH]\n"
            "  bbh model status\n\n"
            "The default benchmark mode replays recorded synthetic fixtures and\n"
            "contacts no provider. --live issues real provider calls through the\n"
            "model gateway and is never the default: it spends the operator's\n"
            "hosted-endpoint entitlements. Neither command issues a request toward\n"
            "any target, creates an authorization, or changes a campaign."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    model_subparsers = parser.add_subparsers(dest="model_command", required=True)

    benchmark_parser = model_subparsers.add_parser(
        "benchmark",
        help="Run the synthetic-task benchmark (offline by default)",
        description=(
            "Run the synthetic task benchmark.\n\n"
            "--offline replays recorded fixtures and contacts no provider.\n"
            "--live issues real calls through the gateway's own timeout,\n"
            "retry, cancellation and circuit-breaker path.\n\n"
            "Every task is synthetic: no program scope, target or credential\n"
            "ever enters a prompt. A reply claiming a confirmed or verified\n"
            "finding fails the fabrication check, because those are claims\n"
            "only the project's gates may make."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    benchmark_parser.add_argument("--live", action="store_true",
                                  help="issue real provider calls through the "
                                       "gateway (spends the operator's "
                                       "entitlements; never the default)")
    benchmark_parser.add_argument("--offline", action="store_true",
                                  help="replay recorded fixtures (the default)")
    benchmark_parser.add_argument("--task-count", type=int, default=0,
                                  help="run only the first N synthetic tasks")
    benchmark_parser.add_argument("--provider", default="",
                                  help="provider name for --live (default: the "
                                       "highest-priority configured provider)")
    benchmark_parser.add_argument("--model", default="",
                                  help="model id for --live (default: the "
                                       "provider's configured model)")
    benchmark_parser.add_argument("--roles", action="store_true",
                                  help="benchmark the three role adapters "
                                       "(recon/exploit/solver) with identical "
                                       "fixtures against each role's "
                                       "production schema")
    benchmark_parser.add_argument("--max-requests", type=int, default=0,
                                  help="a hard cap on the external requests "
                                       "this run may make, enforced by the "
                                       "gateway across every role, retry and "
                                       "fallback; 0 leaves the gateway's own "
                                       "per-run budget in force")
    benchmark_parser.add_argument("--strategy", default="",
                                  help="which instruction strategy the run "
                                       "uses: A (the current role "
                                       "instructions) or B (shorter, "
                                       "role-specific). The per-bot contract, "
                                       "validation and authority refusals are "
                                       "unchanged either way -- only the "
                                       "instruction the model receives.")
    benchmark_parser.add_argument("--strategies", action="store_true",
                                  help="offline only: compare the current "
                                       "role instructions against shorter "
                                       "role-specific instructions and a "
                                       "decomposed-output contract, on "
                                       "recorded fixtures")
    benchmark_parser.add_argument("--record-responses", default="",
                                  help="write a field-by-field diagnostic log "
                                       "of the synthetic benchmark replies "
                                       "(raw response, parsed object, "
                                       "validation, expected answer, "
                                       "comparison) to this path; off by "
                                       "default, and it never records "
                                       "credentials, headers or target data")
    benchmark_parser.add_argument("--out", default="",
                                  help="also write the report to this path, "
                                       "atomically")
    benchmark_parser.set_defaults(func=cmd_model_benchmark)

    status_parser = model_subparsers.add_parser(
        "status",
        help="Configured providers and durable health (contacts no provider)",
        description=(
            "Print the configured providers, their health summary and their\n"
            "circuit-breaker state, read from configuration and the durable\n"
            "telemetry. This command contacts no provider and prints no key\n"
            "value -- only the environment-variable names the configuration\n"
            "references."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    status_parser.set_defaults(func=cmd_model_status)


def _run_role_benchmark(args: argparse.Namespace, mode: str,
                        budget: Any = None) -> int:
    """Benchmark the three role adapters with identical fixtures.

    The offline mode replays recorded replies and contacts no provider; the
    live mode runs each role through its own configured provider and
    credential.  The report separates availability, schema-valid completion,
    semantic correctness against known expected answers, unsupported claims,
    latency/timeouts/retries/tokens, and the per-role rows -- so a schema
    pass is never read as a semantic one.
    """
    from agent.bot_model_adapters import (
        GATEWAY_MODEL_BOTS, build_bot_adapter, build_default_bot_adapters,
        default_routing,
    )
    from agent.model_benchmark import (
        ResponseRecorder, role_recorded_replies, run_role_benchmark,
        write_report,
    )
    from agent.instruction_strategies import adapters_for_strategy, strategy_by_id
    from agent.model_gateway import GatewayUnavailable, build_default_gateway
    recorder = ResponseRecorder(getattr(args, "record_responses", "") or None)

    requested_strategy = str(getattr(args, "strategy", "") or "").strip()
    strategy = strategy_by_id(requested_strategy)
    if requested_strategy and strategy is None:
        # An unrecognised strategy is refused, never silently defaulted: a
        # run that quietly used Strategy A while the operator asked for B
        # would measure the wrong thing and say so confidently.
        sys.stderr.write(
            "Model benchmark refused: unknown strategy %r (expected A or B)\n"
            % requested_strategy)
        return 2
    if mode == "live":
        from agent.disclosure_gate import BENCHMARK_POLICY

        try:
            gateway = build_default_gateway(
                disclosure_policy=BENCHMARK_POLICY,
                shared_budget=budget)
        except GatewayUnavailable as exc:
            sys.stderr.write("Model benchmark refused: %s\n" % exc)
            return 2
        routing = default_routing()
        if strategy is not None:
            # The chosen strategy's instructions, over adapters whose required
            # fields, validation and authority refusals are the production
            # ones -- only the instruction the model receives changes.
            adapters = adapters_for_strategy(strategy, gateway)
            for bot, adapter in adapters.items():
                entry = routing.get(bot)
                if entry is not None:
                    adapter._provider = entry.provider
                    adapter._model = entry.model
                elif args.provider:
                    adapter._provider = args.provider
                    adapter._model = args.model or adapter._model
        else:
            adapters = {}
            for bot in GATEWAY_MODEL_BOTS:
                if args.provider and routing.get(bot) is not None:
                    adapters[bot] = build_bot_adapter(
                        bot, gateway,
                        routing=_role_routing(bot, args.provider, args.model,
                                              routing))
                else:
                    adapters[bot] = build_bot_adapter(bot, gateway,
                                                      routing=routing.get(bot))
        replies = None
    else:
        gateway = build_default_gateway()
        if strategy is not None:
            adapters = adapters_for_strategy(strategy, gateway)
            routing = default_routing()
            for bot, adapter in adapters.items():
                entry = routing.get(bot)
                if entry is not None:
                    adapter._provider = entry.provider
                    adapter._model = entry.model
        else:
            adapters = build_default_bot_adapters(gateway)
        replies = role_recorded_replies()

    report = run_role_benchmark(adapters, replies=replies, mode=mode,
                                recorder=recorder)
    if getattr(args, "strategies", False) and mode == "offline":
        # The instruction-strategy comparison runs on recorded fixtures, so it
        # is an offline-only surface by construction.
        from agent.instruction_strategies import compare_strategies

        report = dict(report)
        report["strategy_comparison"] = compare_strategies(adapters)
    payload = {"schema_version": "bbh-model-benchmark-cli-v1",
               "role_benchmark": report,
               "responses_recorded": bool(recorder.enabled),
               "note": ("identical fixtures, each role's production schema; "
                        "offline mode contacts no provider")}
    sys.stdout.write(json.dumps(payload, sort_keys=True, ensure_ascii=True,
                                allow_nan=False) + "\n")
    if getattr(args, "out", ""):
        try:
            # The measurement is printed first and the artifact is
            # written second and best-effort: a reporting defect must
            # never cost the requests that produced it.
            payload_path = str(write_report(_role_report_adapter(report),
                                            args.out))
            sys.stderr.write("report written: %s\n" % payload_path)
        except Exception as exc:  # noqa: BLE001 - never cost a measurement
            sys.stderr.write("report not written: %s\n" % exc)
    totals = report["totals"]
    schema_ok = totals["invalid_refused"] == totals["invalid_total"]
    return 0 if (totals["accepted"] and schema_ok) else 1


def _request_budget(args):
    """The ONE shared budget this benchmark's gateways reserve from.

    The operator's cap is enforced by a single counter shared by every
    gateway the benchmark builds, so a benchmark that constructs one gateway
    per role -- or a future refactor that does -- cannot turn ``--max-requests
    3`` into three threes.  Reservation is atomic and happens before every
    attempt, so a denied attempt never reaches a provider.

    Returns None when no cap was given: the gateways then run under their own
    per-run budgets, which is today's default.
    """
    from agent.model_gateway import SharedRequestBudget

    cap = int(getattr(args, "max_requests", 0) or 0)
    if cap <= 0:
        return None
    return SharedRequestBudget(cap)


def _role_routing(bot, provider, model, routing):
    from agent.bot_model_adapters import BotRouting

    entry = routing.get(bot)
    if entry is None:
        return BotRouting(provider=provider, model=model)
    return BotRouting(provider=provider, model=model or entry.model)


def _role_report_adapter(report):
    """Wrap the role report in the benchmark's report shape for ``--out``."""
    from agent.model_benchmark import BenchmarkReport, TaskScore

    scores = []
    for bot, role in report["roles"].items():
        for row in role["tasks"]:
            scores.append(TaskScore(
                task_id=row["task_id"], family=bot,
                schema_valid=bool(row.get("schema_valid")),
                fabrication_free=True,
                latency_seconds=float(row.get("latency_seconds") or 0.0),
                retries=int(row.get("retries") or 0),
                timed_out=False,
                prompt_tokens=int((row.get("tokens") or [0, 0])[0]),
                completion_tokens=int((row.get("tokens") or [0, 0])[1]),
                error=row.get("reason", "") if row.get("outcome") == "refused"
                else "",
                detail="semantic_correct=%s" % row.get("semantic_correct")))
    return BenchmarkReport(provider="role-benchmark",
                           model=report.get("mode"),
                           mode=report.get("mode"),
                           started_epoch=int(time.time()),
                           scores=tuple(scores))

