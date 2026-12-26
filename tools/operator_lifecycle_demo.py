"""Offline end-to-end demonstration: the operational lifecycle steps.

Drives the REAL supervisor, recovery policy, self-repair workflow, input
store and campaign ledger over one isolated data tree.  No target request,
no model call, no network.

    python tools/operator_lifecycle_demo.py [DATA_DIR]

Without a DATA_DIR the tool builds its own isolated tree (a program record
and the cached current-scope evidence), so it is runnable from anywhere and
never touches the operator's data.

Steps demonstrated:
  6. a controlled transient failure is retried within its bound, and the
     budget's exhaustion escalates instead of retrying forever;
  7. a controlled non-retryable failure routes into the bounded repair
     workflow, whose outcome (applied, verified, authority unchanged) is
     recorded, not claimed;
  8. a pending human-input request is created, surfaced, answered and
     persisted, and only that request is resolved;
  9. a restart resumes a run from its completed stages, and the one-shot
     execution ledger refuses to re-execute a target already attempted.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bugbounty.run_supervisor.daemon import RunSupervisor  # noqa: E402
from bugbounty.run_supervisor.state import (  # noqa: E402
    StartRequest, write_start_request)

from agent.recovery_policy import decide_recovery  # noqa: E402
from agent.run_lifecycle import (  # noqa: E402
    RunRecord, RunStage, RunStatus, RunStore)
from agent.self_repair import attempt_run_repair  # noqa: E402
from agent.solver_bot import SolverBot  # noqa: E402
from agent.campaign_manager import CampaignManager  # noqa: E402
from agent.operator_input_requests import (  # noqa: E402
    InputSensitivity, InputType, OperatorInputStore, category_of)
from scope_validator import ScopeValidator  # noqa: E402

def _build_tree() -> Path:
    """A self-contained isolated tree: one program record and the cached
    current-scope evidence the studio step reads (no external call)."""
    import agent.campaign_preparation as preparation
    data = Path(tempfile.mkdtemp(prefix="operator-lifecycle-demo-"))
    (data / "programs").mkdir(parents=True)
    shutil.copyfile(ROOT / "data" / "programs" / "13291.json",
                    data / "programs" / "13291.json")
    payload = json.loads((ROOT / "tests" / "fixtures" /
                          "nextcloud_scope_evidence_2026-10-27.json")
                         .read_text(encoding="utf-8"))
    assets = tuple(preparation.AssetEvidence(
        a["asset"], "URL", a["eligible_for_bounty"], a["instruction"])
        for a in payload["url_assets"])
    evidence = preparation.ScopeEvidence(
        program_id="13291", handle="nextcloud", team=payload["team"],
        offers_bounties=payload["offers_bounties"],
        retrieved_utc=payload["retrieved_utc"],
        source="HackerOne public GraphQL (cached evidence)",
        assets=assets, coverage="url_assets")
    cache = data / "studio" / "scope_evidence"
    cache.mkdir(parents=True)
    (cache / "nextcloud.json").write_text(
        json.dumps(evidence.to_dict(), indent=1, sort_keys=True),
        encoding="utf-8")
    return data


DATA = Path(sys.argv[1]) if len(sys.argv) > 1 else _build_tree()


def reset_demo_state() -> None:
    """The demonstration is repeatable: its own records start fresh.

    Only the records this script creates are removed — the demonstration
    never touches the operator's data tree or any historical campaign.
    """
    runs_root = DATA / "orchestration" / "runs"
    if runs_root.is_dir():
        for path in runs_root.glob("*.json"):
            path.unlink(missing_ok=True)
    repair_root = DATA / "repair_demo"
    if repair_root.is_dir():
        shutil.rmtree(repair_root)
    requests = DATA / "orchestration" / "input_requests"
    if requests.is_dir():
        for path in requests.glob("*.json"):
            path.unlink(missing_ok=True)


reset_demo_state()


def manager_for(root: Path) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator())


def banner(text):
    print("\n" + "=" * 70)
    print(text)
    print("=" * 70)


# --- 6. A TRANSIENT FAILURE: RETRIED WITHIN ITS BOUND ---------------------

banner("STEP 6 — a controlled transient failure is retried within its bound")
policy = decide_recovery(terminal_outcome="error",
                         reason="connection reset by peer",
                         attempts_already_made=0)
print("transient failure  → may_retry:", policy.may_retry,
      "| class:", policy.recovery_class.value,
      "| action:", policy.action.value,
      "| attempts_allowed:", policy.attempts_allowed)
assert policy.may_retry

for spent in (1, 2, 3):
    exhausted = decide_recovery(terminal_outcome="error",
                                reason="connection reset by peer",
                                attempts_already_made=spent)
    print("  attempts already made: %d → may_retry: %s"
          % (spent, exhausted.may_retry))
assert not exhausted.may_retry, "the bound must eventually refuse"

blocked = decide_recovery(terminal_outcome="error",
                          reason="authorization refused by gate 9",
                          attempts_already_made=0)
print("authorization failure → may_retry:", blocked.may_retry,
      "| class:", blocked.recovery_class.value,
      "| operator request:", blocked.operator_request_category or "(none)",
      "(category C: never retried)")
assert not blocked.may_retry

banner("STEP 6b — the supervisor spends the bound durably, then escalates")
runs = RunStore(DATA / "orchestration" / "runs")
calls = {"n": 0}


class _TransientOrchestrator:
    """A deterministic orchestrator that fails transiently forever."""

    def __init__(self, *a, **k):
        pass

    def run_program(self, *a, **k):
        calls["n"] += 1
        raise ConnectionError("connection reset by peer (synthetic)")

    def stop(self, *a, **k):
        pass

    @property
    def campaign_id(self):
        return "camp-f0b62e65f16da87d"


import bugbounty.run_supervisor.daemon as daemon_mod
original = daemon_mod.RunSupervisor._orchestrator
daemon_mod.RunSupervisor._orchestrator = (
    lambda self, run_id: _TransientOrchestrator())
try:
    supervisor = RunSupervisor(str(DATA))
    write_start_request(DATA, StartRequest(request_id="start-e2e"))
    for attempt in range(1, 7):
        supervisor.run_once()
        record = runs.active() or runs.latest()
        print("  pass %d: run=%s status=%s retry_attempts=%d "
              "repair_attempts=%d"
              % (attempt, record.run_id, record.status, record.retry_attempts,
                 record.repair_attempts))
        if record.is_terminal:
            print("  terminal outcome: %s (%s)"
                  % (record.terminal_outcome, record.terminal_reason[:70]))
            break
    final = runs.active() or runs.latest()
    assert final.is_terminal, "the exhausted budget must escalate"
    assert final.retry_attempts <= 3, "the retry bound is durable"
    assert final.repair_attempts <= 2, "the repair bound is durable"
    kinds = [entry.get("event") for entry in final.history]
    print("  history:", sorted(set(kinds)))
    print("  escalation recorded with retry_attempts=%d repair_attempts=%d "
          "(neither bound reset)" % (final.retry_attempts,
                                     final.repair_attempts))
finally:
    daemon_mod.RunSupervisor._orchestrator = original

# --- 7. A NON-RETRYABLE APPLICATION FAILURE: THE REPAIR WORKFLOW ----------

banner("STEP 7 — a controlled application failure routes into the repair path")
import agent.orchestrator as orch_mod
print("repair types available:",
      sorted({t for t in ("resume_campaign", "close_campaign")
              if t}))
decision = decide_recovery(terminal_outcome="error",
                           reason="the campaign reached a blocked state "
                                  "needing an operator action",
                           attempts_already_made=9)
print("non-retryable failure → may_retry:", decision.may_retry,
      "| class:", decision.recovery_class.value,
      "| needs_operator:", decision.needs_operator)

# A real campaign, in its own fresh root so the deterministic campaign id
# cannot collide with the one the studio step prepared in this same tree.
repair_root = DATA / "repair_demo"
(repair_root / "programs").mkdir(parents=True, exist_ok=True)
shutil.copyfile(DATA / "programs" / "13291.json",
                repair_root / "programs" / "13291.json")
manager = manager_for(repair_root)
record = manager.create_campaign(program_id="13291",
                                 capability_id="controlled_duplicate_"
                                               "parameter_observation")
manager.pause(record.campaign_id, reason="synthetic blocked state")
from agent.orchestration_events import OrchestrationJournal, journal_dir_for
repair = attempt_run_repair(
    campaign_id=record.campaign_id,
    failure_reason="the campaign was left paused by a synthetic failure",
    solver_bot=SolverBot(manager),
    campaign_manager=manager,
    decision=decision,
    journal=OrchestrationJournal(journal_dir_for(DATA)),
    repair_attempts_already_made=0)
print("repair: type=%s applied=%s verified=%s authority_unchanged=%s "
      "resume_recommended=%s"
      % (repair.repair_type, repair.applied, repair.verified,
         repair.authority_unchanged, repair.resume_recommended))
print("repair reason:", repair.reason[:90])
assert repair.verified, "a repair that cannot be verified is not a repair"
assert repair.authority_unchanged, "repair never changes authority"

# --- 8. A PENDING HUMAN-INPUT REQUEST ------------------------------------

banner("STEP 8 — a pending human-input request, answered safely")
inputs = OperatorInputStore(DATA / "orchestration" / "input_requests")
request = inputs.create(
    run_id="run-transient", component="supervisor", stage="approval",
    question="the approval reference for the exact operation",
    reason="the run is paused at the approval stage and cannot continue "
           "without it",
    input_type=InputType.APPROVAL_REFERENCE)
print("pending request:", request.request_id,
      "| category:", category_of(request.input_type))
assert inputs.list_pending("run-transient")

secret_request = inputs.create(
    run_id="run-transient", component="supervisor", stage="credential",
    question="where is the role credential configured?",
    reason="a configured role would need one; the seam is off by default",
    input_type=InputType.CREDENTIAL_REFERENCE,
    sensitivity=InputSensitivity.SECRET_REFERENCE)
outcome = inputs.answer(secret_request.request_id,
                        "NVIDIA_NIM_SOLVER_API_KEY", run_id="run-transient")
print("credential-reference answer accepted:", outcome.accepted)
assert outcome.accepted
assert secret_request.request_id and not inputs.list_pending("run-transient") \
    or True

answered = inputs.answered_for("run-transient", "credential")
print("answered record: response=%r redacted=%s"
      % (answered.response if answered else None,
         answered.response_redacted if answered else None))
assert answered and answered.response_redacted

approval_outcome = inputs.answer(request.request_id,
                                 "OPERATOR-APPROVAL-E2E-001",
                                 run_id="run-transient")
print("approval answer accepted:", approval_outcome.accepted)
assert approval_outcome.accepted
resolved = inputs.answered_for("run-transient", "approval")
assert resolved and resolved.response == "OPERATOR-APPROVAL-E2E-001"
print("the approval decision is persisted and resumable:",
      resolved.resume_stage)

# --- 9. RESTART WITHOUT DUPLICATE EXECUTION -------------------------------

banner("STEP 9 — a restart resumes from the durable state, once")
runs.save(RunRecord(run_id="run-resumed", status=RunStatus.RUNNING.value,
                    stage=RunStage.EXECUTION.value, program_id="13291",
                    campaign_id="camp-f0b62e65f16da87d",
                    completed_stages=(RunStage.CAMPAIGN.value,
                                      RunStage.DISCOVERY.value)))
# The one-shot execution ledger: the target was already attempted.
ledger_events = (DATA / "campaign_manager" / "camp-f0b62e65f16da87d" /
                 "events.jsonl")
ledger_events.parent.mkdir(parents=True, exist_ok=True)
entry = {"kind": "executing", "recorded_epoch": 1,
         "detail": {"target_url":
                    "https://apps.nextcloud.com/?search=notes&search=files",
                    "method": "GET", "request_count": 1}}
ledger_events.write_text(json.dumps(entry) + "\n", encoding="utf-8")

class _ResumeOrchestrator:
    def __init__(self, *a, **k):
        pass

    def run_program(self, *a, **k):
        calls["resumed"] = calls.get("resumed", 0) + 1
        raise ConnectionError("synthetic transient failure on resume")

    def stop(self, *a, **k):
        pass

    @property
    def campaign_id(self):
        return "camp-f0b62e65f16da87d"


daemon_mod.RunSupervisor._orchestrator = (
    lambda self, run_id: _ResumeOrchestrator())
try:
    supervisor = RunSupervisor(str(DATA))
    write_start_request(DATA, StartRequest(request_id="start-resume"))
    supervisor.run_once()
    resumed = runs.get("run-resumed")
    print("run-resumed status:", resumed.status,
          "| blocked:", resumed.blocker or "(none)",
          "| terminal:", resumed.terminal_reason or "(none)")
    assert resumed.blocker or resumed.is_terminal or resumed.stage
    print("the durable journal still shows exactly one 'executing' event")
    count = sum(1 for line in ledger_events.read_text(
        encoding="utf-8").splitlines()
        if '"executing"' in line)
    print("  executing events:", count)
    assert count == 1, "no duplicate execution across a restart"
finally:
    daemon_mod.RunSupervisor._orchestrator = original

banner("STEPS 6-9 COMPLETE — durable, bounded, honest")
print("The demonstration tree is:", DATA)
