"""`bbh campaign` command group (campaign-manager task).

One operator surface over the campaign manager.  Read commands are safe and
local; state-changing commands are explicit and always delegate to the
manager, which delegates to the existing deterministic services.

`bbh campaign execute` does NOT mean "execute if possible".  It means:
"attempt execution only if every existing authorization, approval and safety
gate permits it."  The manager runs sixteen gates; the first failure stops the
sequence and no request is issued.

The CLI never constructs an HTTP client, never issues a request, and never
issues an authorization envelope.  Envelopes are supplied by the operator as a
file produced outside the engine; the CLI only reads and validates them.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Mapping, Optional

from bugbounty.cli.utils import load_settings, print_json, print_error_and_exit

from agent.campaign_manager import (
    CampaignIsolationError, CampaignManager, CampaignNotFoundError,
    CampaignStateError, LedgerError,
)
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError,
)

DEFAULT_CAPABILITY = "controlled_duplicate_parameter_observation"
DEFAULT_OBJECTIVE = "duplicate_parameter_semantics"


def _manager(args: argparse.Namespace) -> CampaignManager:
    """Build a CampaignManager from settings (or CLI overrides)."""
    from scope_validator import ScopeValidator
    data_dir = _data_dir(args)
    return CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator(),
    )


def _data_dir(args: argparse.Namespace) -> Path:
    """The data tree this command operates on.

    ``--data-dir`` overrides the settings, exactly as it does for ``bbh
    gui``.  The override matters: without it a caller that meant to work on
    an isolated tree would write its campaign records, its event journal and
    its run records into the operator's live tree.
    """
    override = getattr(args, "data_dir", None)
    if override:
        return Path(override)
    return Path(_settings(args).data_dir)


def _settings(args: argparse.Namespace):
    config_path = getattr(args, "config", None)
    return load_settings(config_path)


def _emit(payload: Any, args: argparse.Namespace, title: str = "") -> int:
    if getattr(args, "json", False):
        print_json(payload)
        return 0
    if isinstance(payload, Mapping):
        print("=== %s ===" % title)
        for key, value in payload.items():
            if isinstance(value, (list, tuple)):
                print(f"  {key}: {len(value)} item(s)")
                for item in value[:10]:
                    print(f"    - {_flat(item)}")
                if len(value) > 10:
                    print(f"    ... and {len(value) - 10} more")
            elif isinstance(value, Mapping):
                print(f"  {key}:")
                for k2, v2 in value.items():
                    print(f"    {k2}: {_flat(v2)}")
            else:
                print(f"  {key}: {_flat(value)}")
        return 0
    print(payload)
    return 0


def _flat(value: Any) -> str:
    if value is None:
        return "(none)"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple, dict)):
        try:
            return json.dumps(value, ensure_ascii=False)[:200]
        except (TypeError, ValueError):
            return str(value)[:200]
    return str(value)


def _campaign_id_or_error(manager: CampaignManager,
                          campaign_id: str) -> None:
    try:
        manager.resume_campaign(campaign_id)
    except CampaignNotFoundError:
        print_error_and_exit("Campaign not found: " + campaign_id, 1)
    except LedgerError as exc:
        print_error_and_exit("Campaign state is unreadable: %s" % exc, 1)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_campaign_list(args: argparse.Namespace) -> int:
    """List every campaign this data tree knows about, from BOTH stores.

    A campaign lives in one of two durable stores:

    * the campaign-manager registry (``data/campaign_manager``), created by
      ``bbh campaign start``; and
    * the autonomous scheduler tree (``data/autonomous_campaigns``), created
      by ``bbh campaign launch`` / the GUI launch action.

    Listing only the first store made the command quietly untruthful: a
    campaign the operator had launched was invisible, and was reported as
    "No campaigns found".  Each row now carries ``source`` so the two are
    distinguishable, and the autonomous rows carry the fields an operator
    needs to act on them (status, why it is paused, and any pending input
    request).
    """
    try:
        manager = _manager(args)
        data_dir = _data_dir(args)
        rows = []
        for row in manager.list_campaigns():
            rows.append({**dict(row), "source": "campaign_manager"})

        # The autonomous store is a separate durable tree; a campaign in it has
        # no manager record, so identity collisions should not occur -- but if
        # one does, the manager row wins and the autonomous row is skipped
        # rather than printed twice.
        known = {str(row.get("campaign_id", "")) for row in rows}
        from agent.autonomous_launch import durable_campaigns
        autonomous = []
        for row in durable_campaigns(data_dir):
            campaign_id = str(row.get("campaign_id", ""))
            if not campaign_id or campaign_id in known:
                continue
            known.add(campaign_id)
            pending = row.get("pending_input_requests") or []
            autonomous.append({
                "campaign_id": campaign_id,
                "program_id": row.get("program_id", ""),
                "status": row.get("status", ""),
                "paused_by": row.get("paused_by", ""),
                "pending_input_requests": pending,
                "iterations": row.get("iterations", 0),
                "updated_utc": row.get("updated_utc", ""),
                "source": "autonomous_campaign",
            })

        if getattr(args, "json", False):
            print_json(tuple(rows + autonomous))
            return 0
        if not rows and not autonomous:
            print("No campaigns found. Create one with 'bbh campaign start "
                  "<program>', or launch an autonomous campaign with "
                  "'bbh campaign launch <program>'.")
            return 0
        if rows:
            print("=== Campaigns (campaign manager) ===")
            header = ("%-24s %-10s %-8s %-22s %-12s %-16s %-10s"
                      % ("campaign_id", "program", "state", "blocker",
                         "approval", "authorization", "budget"))
            print(header)
            print("-" * len(header))
            for row in rows:
                print("%-24s %-10s %-8s %-22s %-12s %-16s %-10s" % (
                    row["campaign_id"][:24], str(row["program_id"])[:10],
                    str(row["state"])[:8], str(row.get("blocker", ""))[:22],
                    str(row.get("approval_state", ""))[:12],
                    str(row.get("authorization_state", ""))[:16],
                    str(row.get("budget", ""))[:10]))
        if autonomous:
            if rows:
                print("")
            print("=== Campaigns (autonomous scheduler) ===")
            header = ("%-24s %-10s %-18s %-10s %-7s %-8s %-16s"
                      % ("campaign_id", "program", "status", "paused_by",
                         "inputs", "iter", "updated_utc"))
            print(header)
            print("-" * len(header))
            for row in autonomous:
                print("%-24s %-10s %-18s %-10s %-7d %-8s %-16s" % (
                    row["campaign_id"][:24], str(row.get("program_id", ""))[:10],
                    str(row.get("status", ""))[:18],
                    str(row.get("paused_by", "") or "-")[:10],
                    len(row.get("pending_input_requests") or ()),
                    str(row.get("iterations", 0))[:8],
                    str(row.get("updated_utc", ""))[:16]))
            if any(row.get("pending_input_requests") for row in autonomous):
                print("")
                print("'inputs' counts operator input requests that are "
                      "waiting; answer them in the Campaign Studio.")
        return 0
    except Exception as exc:
        print_error_and_exit("Failed to list campaigns: %s" % exc, 1)


def cmd_campaign_show(args: argparse.Namespace) -> int:
    """Show one campaign, from whichever store actually holds it.

    ``list`` reports both the campaign-manager registry and the autonomous
    scheduler tree, so ``show`` must resolve both.  Falling back to the
    manager alone would print an id in ``list`` and then refuse it here, which
    is the same untruthfulness in a different command.
    """
    try:
        manager = _manager(args)
        campaign_id = str(args.campaign_id)
        from agent.autonomous_launch import campaign_state, durable_campaigns
        data_dir = _data_dir(args)
        if any(str(row.get("campaign_id", "")) == campaign_id
               for row in durable_campaigns(data_dir)):
            state = campaign_state(data_dir, campaign_id)
            if state:
                payload = dict(state)
                payload["source"] = "autonomous_campaign"
                return _emit(payload, args,
                             "Autonomous campaign %s" % campaign_id)
        _campaign_id_or_error(manager, campaign_id)
        return _emit(manager.inspect_campaign(campaign_id), args,
                     "Campaign %s" % campaign_id)
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to show campaign: %s" % exc, 1)


def cmd_campaign_start(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        record = manager.create_campaign(
            program_id=args.program_id,
            capability_id=args.capability or DEFAULT_CAPABILITY,
            objective=args.objective or DEFAULT_OBJECTIVE,
            snapshot_id=args.snapshot or "")
        return _emit({
            "campaign_id": record.campaign_id,
            "program_id": record.program_id,
            "capability_id": record.capability_id,
            "objective": record.objective,
            "scope_fingerprint": record.scope_fingerprint,
            "state": "discovered",
            "next_action": "bbh campaign discover %s" % record.campaign_id,
        }, args, "Campaign created")
    except Exception as exc:
        print_error_and_exit("Failed to start campaign: %s" % exc, 1)


def cmd_campaign_discover(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        discovery = manager.discover_targets(args.campaign_id)
        return _emit(discovery.to_dict(), args, "Target discovery")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to discover targets: %s" % exc, 1)


def cmd_campaign_targets(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        decision = manager.rank_targets(args.campaign_id)
        return _emit(decision.to_dict(), args, "Ranked targets")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to rank targets: %s" % exc, 1)


def cmd_campaign_select(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        decision = manager.select_target(args.campaign_id,
                                         getattr(args, "target", None))
        return _emit(decision.to_dict(), args, "Target selection")
    except SystemExit:
        raise
    except CampaignIsolationError as exc:
        print_error_and_exit("Selection refused: %s" % exc, 1)
    except Exception as exc:
        print_error_and_exit("Failed to select target: %s" % exc, 1)


def cmd_campaign_plan(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        return _emit(manager.build_plan(args.campaign_id), args,
                     "Campaign plan")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to build plan: %s" % exc, 1)


def cmd_campaign_approval(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        if getattr(args, "record_reference", None):
            record = manager.record_approval_reference(
                args.campaign_id, args.record_reference)
            return _emit({
                "campaign_id": record.campaign_id,
                "approval_reference": record.approval_reference,
                "approval_recorded": True,
                "note": "the reference was recorded, not decided; the human "
                        "approval happened outside this engine",
            }, args, "Approval reference recorded")
        payload = manager.request_approval(args.campaign_id,
                                           getattr(args, "target", None))
        return _emit(payload, args, "Approval request")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Approval operation failed: %s" % exc, 1)


def cmd_campaign_authorization(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        payload = manager.request_authorization(
            args.campaign_id,
            anchored_pattern=args.anchored_pattern or "duplicate_parameter",
            target_url=getattr(args, "target", None))
        return _emit(payload, args, "Authorization requirement")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Authorization operation failed: %s" % exc, 1)


def cmd_campaign_envelope(args: argparse.Namespace) -> int:
    """Receive an envelope issued outside the engine, or show the current one."""
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        if not getattr(args, "file", None):
            inspection = manager.inspect_campaign(args.campaign_id)
            envelope = inspection["session"].get("envelope")
            if not envelope:
                print_error_and_exit(
                    "No authorization envelope has been received. The engine "
                    "cannot issue one; an authorization authority must create "
                    "it outside the campaign engine and supply it with "
                    "--file.", 1)
            return _emit(envelope, args, "Authorization envelope")
        path = Path(args.file)
        if not path.is_file():
            print_error_and_exit("Envelope file not found: %s" % path, 1)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError) as exc:
            print_error_and_exit("Envelope file is unreadable: %s" % exc, 2)
        try:
            envelope = CampaignAuthorizationEnvelope.from_dict(payload)
        except EnvelopeError as exc:
            print_error_and_exit("Envelope refused: %s" % exc, 1)
        record = manager.receive_envelope(
            args.campaign_id, envelope,
            approval_reference=getattr(args, "approval_reference", "") or "")
        return _emit({
            "campaign_id": record.campaign_id,
            "envelope_id": record.envelope_id,
            "approval_reference": record.approval_reference,
            "note": "the envelope was received and validated; it was not "
                    "created, widened or re-budgeted by this engine",
        }, args, "Envelope received")
    except SystemExit:
        raise
    except (EnvelopeError, CampaignIsolationError) as exc:
        print_error_and_exit("Envelope refused: %s" % exc, 1)
    except Exception as exc:
        print_error_and_exit("Envelope operation failed: %s" % exc, 1)


def _refusal_message(outcome: Mapping[str, Any]) -> str:
    """A refused execution as the operator reads it.

    The missing-authority record (spec section 14) exists so a refusal names
    the authority it lacks and what would satisfy it.  Without this projection
    the CLI prints an internal gate name and the remediation the record exists
    to carry never reaches the operator.
    """
    parts = ["Execution refused: %s -- %s"
             % (outcome.get("stop_reason"), outcome.get("detail"))]
    record = outcome.get("missing_authority") or {}
    if record.get("remediation"):
        parts.append("missing authority (%s): %s"
                     % (record.get("category") or "unspecified",
                        record["remediation"]))
    parts.append("no request was made and no authorization was created")
    return "\n".join(parts)


def cmd_campaign_execute(args: argparse.Namespace) -> int:
    """Attempt execution only if every gate permits it.

    Invokes the Master Orchestrator which wraps CampaignManager.execute()
    with circuit breakers, terminal outcome classification, and structured
    logging. Does NOT create a parallel authorization or execution engine.
    """
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        runner = _resolve_runner(args, manager, args.campaign_id)
        target = args.target
        if not target:
            inspection = manager.inspect_campaign(args.campaign_id)
            record = inspection["record"]
            target = record.get("selected_target") or ""
        if not target:
            print_error_and_exit(
                "No target: select one first with 'bbh campaign select'.", 1)

        # Invoke the orchestrator — it wraps CampaignManager.execute() with
        # circuit breakers, terminal outcomes, and structured logging.
        from agent.orchestrator import Orchestrator
        orch = Orchestrator(campaign_manager=manager)
        result = orch.start(
            args.campaign_id,
            live_runner=runner,
            target_url=target,
        )
        outcome = result.to_dict()
        if outcome.get("outcome") in ("blocked", "stopped", "error",
                                       "budget_exhausted"):
            campaign_outcome = outcome.get("metadata", {}).get(
                "campaign_outcome")
            if isinstance(campaign_outcome, Mapping):
                if getattr(args, "json", False):
                    print_json(campaign_outcome)
                    raise SystemExit(1)
                print_error_and_exit(_refusal_message(campaign_outcome), 1)
            if getattr(args, "json", False):
                print_json(outcome)
                raise SystemExit(1)
            print_error_and_exit(
                "Execution refused (%s): %s" % (outcome.get("outcome"),
                                                outcome.get("outcome_reason", "")), 1)
        return _emit(outcome, args, "Orchestrated execution")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Execution failed: %s" % exc, 1)


def cmd_campaign_runs(args: argparse.Namespace) -> int:
    """List the autonomous runs and their recorded state.

    Read-only.  Every row comes from the durable run records, so the CLI
    and the operator GUI report the same run.
    """
    try:
        from agent.run_lifecycle import RunStore
        from agent.run_service import data_dir_for
        store = RunStore(data_dir_for(_manager(args)) / "orchestration" / "runs")
        rows = [record.to_dict() for record in store.list_all()]
        if getattr(args, "json", False):
            print_json({"runs": rows, "count": len(rows)})
            return 0
        if not rows:
            print("No runs recorded.")
            return 0
        for row in rows:
            print("%-24s %-10s %-14s %s" % (
                row.get("run_id", ""), row.get("status", ""),
                row.get("stage", ""), row.get("program_id", "")))
        return 0
    except Exception as exc:
        print_error_and_exit("Could not list the runs: %s" % exc, 1)


def cmd_campaign_answer(args: argparse.Namespace) -> int:
    """Answer a pending operator input request.

    The answer is validated against the request's own rules before it is
    stored, and it is correlated with the run it belongs to, so an answer
    can never resume a different run.  Recording an answer supplies
    information only: it authorises no request.
    """
    try:
        from agent.operator_input_requests import OperatorInputStore
        from agent.run_service import data_dir_for
        store = OperatorInputStore(
            data_dir_for(_manager(args)) / "orchestration" / "input_requests")
        outcome = store.answer(args.request_id, args.value,
                               run_id=getattr(args, "run_id", "") or "")
        if not outcome.accepted:
            print_error_and_exit("The answer was refused: %s"
                                 % (outcome.error or "unknown reason"), 1)
        payload = {
            "request_id": outcome.request_id,
            "run_id": outcome.run_id,
            "accepted": True,
            "request": (outcome.request.to_public_dict()
                        if outcome.request is not None else None),
        }
        return _emit(payload, args, "Answer recorded")
    except Exception as exc:
        print_error_and_exit("The answer was refused: %s" % exc, 1)


def cmd_campaign_launch(args: argparse.Namespace) -> int:
    """Launch one autonomous campaign: program and mode in, everything else
    is the platform's work.

    The launch is a durable supervisor task, exactly as the GUI path: this
    command queues the launch request through the run supervisor's own
    protocol, then runs bounded supervisor passes in this process so a
    command-line operator sees the campaign progress without a daemon.
    The durable state, the report and the supervisor remain the source of
    truth; a background supervisor continues the campaign after this
    process exits.
    """
    from agent import autonomous_launch
    from bugbounty.run_supervisor import state as supervisor_state

    data_dir = _data_dir(args)
    program_id = args.program_id
    mode = getattr(args, "mode", "coverage") or "coverage"
    operator_policy = _operator_policy(args)

    plan, blocked = autonomous_launch.prepare_launch_plan(
        data_dir=data_dir, program_id=program_id, mode=mode,
        operator_policy=operator_policy,
        model_assist=bool(getattr(args, "model_assist", False)))
    if blocked is not None:
        if getattr(args, "json", False):
            print_json(blocked)
        print_error_and_exit(
            "Launch blocked: %s" % blocked.get("error", "unknown reason"), 1)
        return 1

    campaign_id = autonomous_launch.campaign_id_for(
        program_id, mode,
        research_protocol=str(plan.get("research_protocol", "")))
    request = supervisor_state.LaunchRequest(
        request_id="launch-%s" % campaign_id,
        requested_by="cli", program_id=program_id, mode=mode,
        operator_policy=(dict(operator_policy)
                         if operator_policy else None),
        model_assist=bool(getattr(args, "model_assist", False)),
        created_epoch=int(time.time()),
        note="queued by the campaign launch command")
    supervisor_state.write_launch_request(data_dir, request)

    # Bounded passes, the same ones the supervisor daemon runs: enough to
    # show progress here, never a long-running request.
    from bugbounty.run_supervisor.daemon import (
        CAMPAIGN_TICK_ITERATIONS, RunSupervisor)
    supervisor = RunSupervisor(str(data_dir))
    passes = 5
    terminal = ("stopped", "completed", "blocked", "budget_exhausted")
    for _index in range(passes):
        supervisor.run_once()
        if any(row["status"] in terminal or row["status"].startswith(
                "awaiting")
               for row in autonomous_launch.durable_campaigns(data_dir)
               if row["campaign_id"] == campaign_id):
            break

    # ``report`` is the operator's explicit ask for the full report, so it is
    # the one caller that embeds it; the live view itself never does (the
    # report is 53 MB on the live campaign).
    wants_report = bool(getattr(args, "report", False))
    state = autonomous_launch.campaign_state(
        data_dir, campaign_id, include_report=wants_report)
    if wants_report:
        report = (state or {}).get("report") or {}
        if report:
            print_json(report)
            return 0
    if state is None:
        payload = {"campaign_id": campaign_id, "mode": mode,
                   "status": "queued",
                   "note": "the launch request is queued; the run "
                           "supervisor claims it on its next pass"}
        return _emit(payload, args, "Campaign launch queued")
    # Counts come from the TRUE totals, never from the bounded lists: the
    # live view caps what it carries, and a cap must not become a count.
    totals = state.get("totals") or {}
    payload = {
        "campaign_id": campaign_id,
        "mode": mode,
        "status": state.get("status", "queued"),
        "terminal_reason": state.get("terminal_reason", ""),
        "eligible_assets": len(state.get("plan", {}).get("assets") or ()),
        "observations": totals.get("observations", 0),
        "hypotheses": totals.get("hypotheses", 0),
        "candidate_relationships": totals.get(
            "candidate_relationships", 0),
        "pending_input_requests": [
            {"request_id": r.get("request_id"), "asset": r.get("asset")}
            for r in state.get("input_requests") or []
            if r.get("status") == "pending"],
        "pending_approvals": [
            {"fingerprint": a.get("fingerprint"), "asset": a.get("asset")}
            for a in state.get("approvals") or ()
            if a.get("status") == "pending"],
    }
    return _emit(payload, args, "Campaign launched")


def _operator_policy(args: argparse.Namespace):
    """The operator's configured limits, as the planner reads them.

    Absent a configured value the planner keeps its conservative default
    and records the unknown limit in the plan: an unspecified limit is
    never read as unlimited authorization.
    """
    settings = _settings(args)
    extra = getattr(settings, "extra", None) or {}
    research = extra.get("research") or {}
    policy = {}
    for name, key in (("per_asset_requests", "per_asset_requests"),
                      ("per_action_requests", "per_action_requests"),
                      ("campaign_total_requests",
                       "campaign_request_limit"),
                      ("requests_per_window", "requests_per_window"),
                      ("window_seconds", "window_seconds")):
        value = research.get(key)
        if value is not None:
            policy[name] = value
    return policy or None


def cmd_campaign_run(args: argparse.Namespace) -> int:
    """Run the complete research workflow for a program in one command.

    Discovery -> ranking -> selection -> approval -> envelope -> execution
    -> terminal outcome. Reuses the existing CampaignManager through the
    Master Orchestrator; no parallel authorization or execution engine.
    A missing approval or envelope stops the run safely and records BLOCKED.
    """
    try:
        from agent.run_lifecycle import RunRecord, RunStatus, RunStore, new_run_id
        from agent.run_service import (
            build_orchestrator, data_dir_for, run_program_workflow,
        )
        manager = _manager(args)
        # The data tree is derived from the manager itself, so a run record
        # can never land in a different tree than the campaign it belongs to.
        data_dir = data_dir_for(manager)
        store = RunStore(data_dir / "orchestration" / "runs")
        # The same builder the operator GUI's supervisor uses, so both
        # surfaces run the identical lifecycle over the identical stores.
        orch = build_orchestrator(manager, data_dir=data_dir)

        # A run that is paused for operator input is resumed, not restarted:
        # it continues from the stage it paused at, with its work intact.
        paused = None
        for record in store.list_all():
            if record.program_id == args.program_id \
                    and record.status == RunStatus.AWAITING_INPUT.value:
                paused = record
                break
        if paused is not None:
            store.update(paused.run_id, status=RunStatus.RUNNING.value)
            run_id = paused.run_id
            campaign_id = paused.campaign_id
            completed = paused.completed_stages
        else:
            run_id = new_run_id(args.program_id,
                                args.capability or DEFAULT_CAPABILITY)
            campaign_id = ""
            completed = ()
            store.save(RunRecord(
                run_id=run_id,
                status=RunStatus.RUNNING.value,
                program_id=args.program_id,
                capability_id=args.capability or DEFAULT_CAPABILITY,
                created_epoch=int(time.time()),
                updated_epoch=int(time.time()),
                started_epoch=int(time.time()),
                requested_by="cli",
            ))

        result = run_program_workflow(
            manager, orch,
            program_id=args.program_id,
            capability_id=args.capability or DEFAULT_CAPABILITY,
            approval_reference=getattr(args, "approval", "") or "",
            live_runner=_resolve_runner_for(args, manager),
            run_id=run_id,
            campaign_id=campaign_id,
            completed_stages=completed,
        )
        outcome = result.to_dict()
        if outcome.get("outcome") == "awaiting_input":
            # Not a refusal: the run is paused at a durable checkpoint
            # because it needs something only the operator can supply.
            if getattr(args, "json", False):
                print_json(outcome)
                return 0
            print("Run paused (%s): %s" % (outcome.get("outcome"),
                                           outcome.get("outcome_reason", "")))
            return 0
        if outcome.get("outcome") in ("blocked", "stopped", "error",
                                       "budget_exhausted"):
            if getattr(args, "json", False):
                print_json(outcome)
                raise SystemExit(1)
            print_error_and_exit(
                "Run refused (%s): %s" % (outcome.get("outcome"),
                                          outcome.get("outcome_reason", "")), 1)
        return _emit(outcome, args, "Workflow completed")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Run failed: %s" % exc, 1)


def _resolve_runner_for(args: argparse.Namespace, manager: Any) -> Any:
    """Resolve the live runner for a run command (optional)."""
    try:
        return _resolve_runner(args, manager, getattr(args, "campaign_id", "") or "")
    except Exception:
        return None


def _load_persisted_authorization(payload: Any) -> Any:
    """Rebuild a LiveAuthorization from its own persisted record.

    The frozen Phase 31 module publishes the writer (``to_dict``) and the
    fail-closed builder (``validate_live_authorization``) but no reader, so the
    reader lives here at the CLI boundary rather than inside the frozen
    artifact.  A persisted record is not trusted because it is on disk: every
    field is rebuilt through the same validation a fresh authorization must
    pass, and the stored ``auth_id`` is re-derived and compared, so a record
    edited after issuance is refused.
    """
    from agent.live_authorization import (
        LIVE_AUTH_SCHEMA_VERSION, CredentialPolicy, LiveAuthError,
        RedirectPolicy, validate_live_authorization)
    if not isinstance(payload, dict):
        raise LiveAuthError(
            "a live authorization record must be an object, not %s"
            % type(payload).__name__)
    if payload.get("schema_version") != LIVE_AUTH_SCHEMA_VERSION:
        raise LiveAuthError(
            "schema_version %r is not %r: a record serialized under another "
            "model of authorization is not this authorization"
            % (payload.get("schema_version"), LIVE_AUTH_SCHEMA_VERSION))
    required = ("auth_id", "program_id", "test_case_id", "capability",
                "hostname", "authorization_reference", "ports",
                "allowed_paths", "permitted_methods", "redirect_policy",
                "credential_policy", "expiration_epoch", "max_requests",
                "human_approval_recorded")
    missing = tuple(name for name in required if name not in payload)
    if missing:
        raise LiveAuthError(
            "the record is missing a required field: %s" % ", ".join(missing))
    try:
        ports_field = payload["ports"]
        paths_field = payload["allowed_paths"]
        methods_field = payload["permitted_methods"]
        if not isinstance(ports_field, (list, tuple)) or \
                not all(isinstance(p, int) and not isinstance(p, bool)
                        for p in ports_field):
            raise LiveAuthError("ports must be a list of integers")
        if not isinstance(paths_field, (list, tuple)) or \
                not all(isinstance(p, str) for p in paths_field):
            raise LiveAuthError("allowed_paths must be a list of strings")
        if not isinstance(methods_field, (list, tuple)) or \
                not all(isinstance(m, str) for m in methods_field):
            raise LiveAuthError(
                "permitted_methods must be a list of strings")
        auth = validate_live_authorization(
            program_id=str(payload["program_id"]),
            test_case_id=str(payload["test_case_id"]),
            capability=str(payload["capability"]),
            hostname=str(payload["hostname"]),
            authorization_reference=str(payload["authorization_reference"]),
            allowed_paths=tuple(paths_field),
            ports=frozenset(ports_field),
            permitted_methods=frozenset(methods_field),
            max_requests=int(payload["max_requests"]),
            redirect_policy=RedirectPolicy(payload["redirect_policy"]),
            credential_policy=CredentialPolicy(payload["credential_policy"]),
            credential_reference=payload.get("credential_reference"),
            human_approval_recorded=bool(payload["human_approval_recorded"]),
            expiration_epoch=int(payload["expiration_epoch"]),
            # Structural validation only: whether an expired authorization may
            # still be used is decided by the expiration gate and the runner,
            # not by the loader.
            current_epoch=0,
        )
    except (TypeError, ValueError) as exc:
        raise LiveAuthError(
            "a field of the record is malformed and cannot be read as an "
            "authorization: %s" % exc)
    # Re-derive the identity digest and compare it with the stored one.  The
    # digest covers the identity fields; a field outside it is still bound by
    # the validation above and by the execution gates.
    from agent.live_authorization import _auth_id
    expected = _auth_id(auth.program_id, auth.test_case_id, auth.hostname,
                        auth.capability, auth.authorization_reference,
                        auth.credential_reference)
    if payload.get("auth_id") != expected:
        raise LiveAuthError(
            "the record's auth_id does not match its own fields: a record "
            "edited after issuance is refused")
    return auth


def _resolve_runner(args: argparse.Namespace, manager: CampaignManager,
                    campaign_id: str) -> Optional[Any]:
    """Resolve the Phase 31 runner, or None if the route is unavailable.

    The CLI never constructs a network client.  A runner exists only when a
    persisted, validated LiveAuthorization record is already on disk for this
    campaign's capability and target -- which is itself the output of the
    existing approval and authorization boundaries.  The record is
    re-validated on load; the gates then run in full regardless.

    The resolution itself is ONE implementation shared with the GUI's
    Campaign Studio (:func:`agent.campaign_preparation.resolve_live_runner`);
    this function only translates its outcome into CLI messages, so a CLI
    and a GUI resolution can never drift apart.

    A record that is *absent* means the route is unavailable, and gate 15
    reports that through its missing-authority record.  A record that is
    *present but invalid* is reported instead: downgrading a malformed
    authorization to "no authorization" would hide a misconfiguration behind
    an unrelated gate refusal.
    """
    from agent.campaign_preparation import resolve_live_runner

    runner, resolution_error = resolve_live_runner(
        manager, Path(_settings(args).data_dir), campaign_id)
    if runner is not None:
        return runner
    if resolution_error is None:
        return None
    # The original CLI contract is preserved exactly: a record that is
    # *absent*, or one that names a different program or capability, means
    # the route is unavailable and gate 15 reports that through its
    # missing-authority record.  A record that is present but *invalid*
    # (unreadable or refused on re-validation) is reported instead:
    # downgrading a malformed authorization to "no authorization" would
    # hide a misconfiguration behind an unrelated gate refusal.
    if resolution_error.kind in ("absent", "mismatch"):
        return None
    print_error_and_exit(
        "The persisted Phase 31 authorization record is %s: %s. Execution "
        "stops here; it is not treated as an absent record"
        % (resolution_error.kind, resolution_error.detail), 3)
    return None


def _orchestrator_for(args: argparse.Namespace):
    """Build an Orchestrator over the same CampaignManager as the CLI."""
    from agent.orchestrator import Orchestrator
    return Orchestrator(campaign_manager=_manager(args))


def cmd_campaign_pause(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        record = manager.pause(args.campaign_id,
                               reason=args.reason or "operator pause")
        # Mirror the pause into the orchestrator's persisted state so the
        # two lifecycles agree (the security gates are unchanged).
        orch_state = "paused"
        try:
            _orchestrator_for(args).pause()
            orch_state = "paused"
        except Exception:
            orch_state = "unavailable"
        return _emit({
            "campaign_id": record.campaign_id,
            "paused": record.paused,
            "orchestrator_state": orch_state,
            "note": "a pause is operator convenience; every security gate "
                    "still runs in full on the next execution attempt",
        }, args, "Campaign paused")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to pause campaign: %s" % exc, 1)


def cmd_campaign_resume(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        record = manager.resume(args.campaign_id)
        orch_state = "unavailable"
        try:
            _orchestrator_for(args).resume()
            orch_state = "running"
        except Exception:
            pass
        return _emit({
            "campaign_id": record.campaign_id,
            "paused": record.paused,
            "orchestrator_state": orch_state,
        }, args, "Campaign resumed")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to resume campaign: %s" % exc, 1)


def cmd_campaign_close(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        payload = manager.close(args.campaign_id,
                                reason=args.reason or "closed by operator")
        orch_state = "unavailable"
        try:
            _orchestrator_for(args).stop(reason=args.reason or "closed")
            orch_state = "stopped"
        except Exception:
            pass
        if isinstance(payload, Mapping):
            payload = dict(payload)
            payload["orchestrator_state"] = orch_state
        return _emit(payload, args, "Campaign closed")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Failed to close campaign: %s" % exc, 1)


def cmd_campaign_replay(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        return _emit(manager.replay(args.campaign_id), args,
                     "Campaign replay")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Replay failed: %s" % exc, 1)


def cmd_campaign_audit(args: argparse.Namespace) -> int:
    try:
        manager = _manager(args)
        _campaign_id_or_error(manager, args.campaign_id)
        audit = manager.export_audit(args.campaign_id)
        if getattr(args, "out", None):
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(audit, indent=2, sort_keys=True),
                                encoding="utf-8")
            print("Audit written to %s (%d bytes, %d secrets printed)"
                  % (out_path, out_path.stat().st_size,
                     audit.get("secrets_printed", 0)))
            return 0
        return _emit(audit, args, "Campaign audit")
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Audit failed: %s" % exc, 1)


def cmd_campaign_export(args: argparse.Namespace) -> int:
    """Export the deterministic campaign view (alias of audit with a file)."""
    args.out = args.out or None
    return cmd_campaign_audit(args)


def cmd_campaign_dashboard(args: argparse.Namespace) -> int:
    """Render one dashboard view.  Read-only; never mutates campaign state."""
    try:
        from agent.operator_dashboard import OperatorDashboard
        manager = _manager(args)
        dashboard = OperatorDashboard(manager)
        view = args.view
        campaign_id = getattr(args, "campaign_id", None)
        views = {
            "mission": lambda: dashboard.mission_control(),
            "detail": lambda: dashboard.campaign_detail(campaign_id),
            "approval": lambda: dashboard.approval_center(),
            "authorization": lambda:
                dashboard.authorization_center(campaign_id),
            "targets": lambda: dashboard.target_explorer(campaign_id),
            "evidence": lambda:
                dashboard.evidence_explorer(campaign_id),
            "graph": lambda: dashboard.evidence_graph(campaign_id),
            "timeline": lambda: dashboard.timeline(campaign_id),
            "loop": lambda: dashboard.research_loop(campaign_id),
            "ai": lambda: dashboard.ai_reasoning(campaign_id),
            "capability": lambda: dashboard.capability_matrix(campaign_id),
            "readiness": lambda:
                dashboard.campaign_readiness(campaign_id),
        }
        if view not in views:
            print_error_and_exit(
                "Unknown view '%s'. Available: %s"
                % (view, ", ".join(sorted(views))), 2)
        if view not in ("mission", "approval", "capability") and not campaign_id:
            print_error_and_exit(
                "This view requires a campaign id.", 2)
        return _emit(views[view](), args, "Dashboard: %s" % view)
    except SystemExit:
        raise
    except Exception as exc:
        print_error_and_exit("Dashboard failed: %s" % exc, 1)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_campaign_parser(subparsers) -> None:
    """Build the `bbh campaign` command group."""
    campaign_parser = subparsers.add_parser(
        "campaign", help="Multi-campaign operator management (read-safe by default)")
    campaign_subparsers = campaign_parser.add_subparsers(
        dest="campaign_cmd", required=True)

    def common(parser) -> None:
        parser.add_argument("--config", help="Alternate settings file")
        parser.add_argument("--data-dir",
                            help="Override the persisted data directory")
        parser.add_argument("--json", action="store_true",
                            help="Output as JSON")

    # campaign list
    list_parser = campaign_subparsers.add_parser("list", help="List all campaigns")
    common(list_parser)
    list_parser.set_defaults(func=cmd_campaign_list)

    # campaign show
    show_parser = campaign_subparsers.add_parser("show", help="Show campaign state")
    show_parser.add_argument("campaign_id", help="Campaign ID")
    common(show_parser)
    show_parser.set_defaults(func=cmd_campaign_show)

    # campaign start
    start_parser = campaign_subparsers.add_parser(
        "start", help="Create a campaign for a persisted program")
    start_parser.add_argument("program_id", help="Program ID (must already be persisted)")
    start_parser.add_argument("--capability", help="Capability id (default: %s)"
                              % DEFAULT_CAPABILITY)
    start_parser.add_argument("--objective", help="Semantic objective")
    start_parser.add_argument("--snapshot", help="Snapshot id to pin")
    common(start_parser)
    start_parser.set_defaults(func=cmd_campaign_start)

    # campaign discover
    discover_parser = campaign_subparsers.add_parser(
        "discover", help="Discover concrete in-scope targets (offline)")
    discover_parser.add_argument("campaign_id", help="Campaign ID")
    common(discover_parser)
    discover_parser.set_defaults(func=cmd_campaign_discover)

    # campaign targets
    targets_parser = campaign_subparsers.add_parser(
        "targets", help="Rank discovered targets deterministically")
    targets_parser.add_argument("campaign_id", help="Campaign ID")
    common(targets_parser)
    targets_parser.set_defaults(func=cmd_campaign_targets)

    # campaign select
    select_parser = campaign_subparsers.add_parser(
        "select", help="Apply the deterministic selection rule")
    select_parser.add_argument("campaign_id", help="Campaign ID")
    select_parser.add_argument("target", nargs="?",
                               help="Optional target; must equal the "
                                    "deterministic selection")
    common(select_parser)
    select_parser.set_defaults(func=cmd_campaign_select)

    # campaign plan
    plan_parser = campaign_subparsers.add_parser("plan", help="Build the offline plan")
    plan_parser.add_argument("campaign_id", help="Campaign ID")
    common(plan_parser)
    plan_parser.set_defaults(func=cmd_campaign_plan)

    # campaign approval
    approval_parser = campaign_subparsers.add_parser(
        "approval", help="Prepare the approval request, or record an approval reference")
    approval_parser.add_argument("campaign_id", help="Campaign ID")
    approval_parser.add_argument("--target", help="Target URL")
    approval_parser.add_argument("--record-reference",
                                 help="Record an approval reference decided "
                                      "outside the engine")
    common(approval_parser)
    approval_parser.set_defaults(func=cmd_campaign_approval)

    # campaign authorization
    authorization_parser = campaign_subparsers.add_parser(
        "authorization", help="Prepare the authorization requirement")
    authorization_parser.add_argument("campaign_id", help="Campaign ID")
    authorization_parser.add_argument("--target", help="Target URL")
    authorization_parser.add_argument("--anchored-pattern", default="duplicate_parameter")
    common(authorization_parser)
    authorization_parser.set_defaults(func=cmd_campaign_authorization)

    # campaign envelope
    envelope_parser = campaign_subparsers.add_parser(
        "envelope", help="Show or receive an authorization envelope")
    envelope_parser.add_argument("campaign_id", help="Campaign ID")
    envelope_parser.add_argument("--file", help="Envelope JSON issued outside "
                                                "the engine")
    envelope_parser.add_argument("--approval-reference",
                                 help="Approval reference the envelope rests on")
    common(envelope_parser)
    envelope_parser.set_defaults(func=cmd_campaign_envelope)

    # campaign execute
    execute_parser = campaign_subparsers.add_parser(
        "execute", help="Attempt execution only if every gate permits it")
    execute_parser.add_argument("campaign_id", help="Campaign ID")
    execute_parser.add_argument("--target", help="Target URL")
    execute_parser.add_argument("--method", default="GET", help="HTTP method")
    execute_parser.add_argument("--requests", type=int, default=1,
                                help="Request count for this operation")
    common(execute_parser)
    execute_parser.set_defaults(func=cmd_campaign_execute)

    # campaign run (single-command workflow)
    launch_parser = campaign_subparsers.add_parser(
        "launch", help="Launch an autonomous campaign: the platform plans "
                       "and schedules the research itself")
    launch_parser.add_argument("program_id", help="Program ID")
    launch_parser.add_argument(
        "--mode", default="coverage",
        help="Campaign mode: discovery, coverage, chain_discovery or "
             "comprehensive (a scheduling policy, never an authorization "
             "change)")
    launch_parser.add_argument(
        "--report", action="store_true",
        help="Print the reproducible final report")
    launch_parser.add_argument(
        "--model-assist", action="store_true",
        help="Enable advisory model readings where they add value "
             "(never required, never authoritative)")
    common(launch_parser)
    launch_parser.set_defaults(func=cmd_campaign_launch)

    run_parser = campaign_subparsers.add_parser(
        "run", help="Run the complete research workflow for a program")
    run_parser.add_argument("program_id", help="Program ID")
    run_parser.add_argument("--capability", help="Capability ID")
    run_parser.add_argument("--approval", help="Recorded approval reference")
    run_parser.add_argument("--campaign-id", help="Existing campaign ID")
    common(run_parser)
    run_parser.set_defaults(func=cmd_campaign_run)

    # campaign pause
    pause_parser = campaign_subparsers.add_parser("pause", help="Pause the campaign")
    pause_parser.add_argument("campaign_id", help="Campaign ID")
    pause_parser.add_argument("--reason", help="Pause reason")
    common(pause_parser)
    pause_parser.set_defaults(func=cmd_campaign_pause)

    # campaign resume
    resume_parser = campaign_subparsers.add_parser(
        "resume", help="Resume a paused campaign")
    resume_parser.add_argument("campaign_id", help="Campaign ID")
    common(resume_parser)
    resume_parser.set_defaults(func=cmd_campaign_resume)

    # campaign close
    close_parser = campaign_subparsers.add_parser("close", help="Close the campaign")
    close_parser.add_argument("campaign_id", help="Campaign ID")
    close_parser.add_argument("--reason", help="Closure reason")
    common(close_parser)
    close_parser.set_defaults(func=cmd_campaign_close)

    # campaign replay
    replay_parser = campaign_subparsers.add_parser(
        "replay", help="Verify and replay the campaign in this process")
    replay_parser.add_argument("campaign_id", help="Campaign ID")
    common(replay_parser)
    replay_parser.set_defaults(func=cmd_campaign_replay)

    # campaign audit
    audit_parser = campaign_subparsers.add_parser(
        "audit", help="Export the deterministic audit trail")
    audit_parser.add_argument("campaign_id", help="Campaign ID")
    audit_parser.add_argument("--out", help="Write the audit to this file")
    common(audit_parser)
    audit_parser.set_defaults(func=cmd_campaign_audit)

    # campaign export (alias)
    export_parser = campaign_subparsers.add_parser(
        "export", help="Export the audit trail to a file")
    export_parser.add_argument("campaign_id", help="Campaign ID")
    export_parser.add_argument("--out", required=True,
                               help="Output file (required)")
    common(export_parser)
    export_parser.set_defaults(func=cmd_campaign_export)

    # campaign dashboard
    dashboard_parser = campaign_subparsers.add_parser(
        "dashboard", help="Render a read-only operator view")
    dashboard_parser.add_argument("view", help="View name")
    dashboard_parser.add_argument("campaign_id", nargs="?",
                                  help="Campaign ID (required by most views)")
    common(dashboard_parser)
    dashboard_parser.set_defaults(func=cmd_campaign_dashboard)

    # campaign runs
    runs_parser = campaign_subparsers.add_parser(
        "runs", help="List the autonomous runs and their state")
    common(runs_parser)
    runs_parser.set_defaults(func=cmd_campaign_runs)

    # campaign answer
    answer_parser = campaign_subparsers.add_parser(
        "answer", help="Answer a pending operator input request")
    answer_parser.add_argument("request_id", help="The input request id")
    answer_parser.add_argument("--value", required=True,
                               help="The answer to the request")
    answer_parser.add_argument("--run-id", default="",
                               help="The run the request belongs to "
                                    "(correlation is checked)")
    common(answer_parser)
    answer_parser.set_defaults(func=cmd_campaign_answer)
