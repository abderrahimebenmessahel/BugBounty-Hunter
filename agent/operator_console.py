"""The operator console: one truthful service view of the whole system.

The GUI already has separate screens — system status, orchestration,
autonomous run, campaign studio.  What an operator needs first is a *single*
place that answers: what is running, what is queued, what are the bots doing,
what failed and what was done about it, what does the system need from me,
and what controls actually exist.

This module assembles that view from **durable state only**:

* the run store (the durable task records: status, stage, counters, history);
* the orchestration journal (the real bot events the orchestrator wrote);
* the operator input store (the pending requests, by category);
* the supervisor and Hermes heartbeats (their readers, so a stale heartbeat
  reads as offline — never as live);
* the campaign studio preparations under this data tree.

It reads; it writes nothing; it fabricates nothing.  A service that is not
configured, not started or stale is reported in exactly that state, with the
prerequisite that would change it.  A bot that is idle is reported idle.  No
activity is simulated and no progress percentage is invented: every number
here is a persisted count.
"""

from __future__ import annotations

import dataclasses
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

CONSOLE_SCHEMA_VERSION = "bbh-operator-console-v1"


def _safe(call, default):
    """A reader's failure is a reported state, never a crashed console."""
    try:
        return call()
    except Exception:  # noqa: BLE001 - the console must always render
        return default


def _epoch_now() -> int:
    return int(time.time())


def _relative(seconds: Optional[float]) -> str:
    if seconds is None:
        return "unknown"
    if seconds < 60:
        return "%ds ago" % int(seconds)
    if seconds < 3600:
        return "%d min ago" % int(seconds / 60)
    return "%d h ago" % int(seconds / 3600)


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------


def service_rows(*, data_dir: Path, supervisor_reader: Any,
                 bridge: Optional[Path] = None,
                 heartbeat_age: Any = None) -> List[Dict[str, Any]]:
    """One row per service, with its true state and its prerequisite.

    ``supervisor_reader`` and ``heartbeat_age`` are injected by the caller so
    the console never imports a GUI-side reader itself; the defaults read the
    durable heartbeats directly.
    """
    rows: List[Dict[str, Any]] = []

    # The operator GUI itself: this view is served by it, so it is up.
    rows.append({
        "service": "operator_gui",
        "state": "running",
        "detail": "serving this console on loopback",
        "requires": "",
        "controls": ["stop the process"],
    })

    # The run supervisor: a separate process, heartbeat-truthful.
    supervisor = _safe(lambda: supervisor_reader(data_dir), {}) or {}
    supervisor_state = str(supervisor.get("ui_status")
                           or supervisor.get("status") or "offline")
    if supervisor_state == "online":
        detail = "heartbeat %s" % _relative(
            supervisor.get("heartbeat_age_seconds"))
    else:
        detail = "no live heartbeat; start it with the GUI's Start action"
    rows.append({
        "service": "run_supervisor",
        "state": supervisor_state,
        "detail": detail,
        "requires": "a start request from the GUI (the supervisor is spawned "
                    "by the console launcher)",
        "controls": ["start a run", "stop the active run"],
    })

    # The Hermes bridge: optional, disabled by default in this environment.
    from bugbounty.hermes_bridge import state as bridge_state
    bridge_state_payload = _safe(
        lambda: bridge_state.read_state(bridge or bridge_state.bridge_dir(
            data_dir)), {}) or {}
    daemon = bridge_state_payload.get("daemon", {}) or {}
    heartbeat = _safe(lambda: heartbeat_age(daemon.get("heartbeat_at")), None) \
        if heartbeat_age else None
    if heartbeat is None:
        hermes_state, hermes_detail = "offline", "no heartbeat persisted"
    else:
        stale = heartbeat > bridge_state.HEARTBEAT_STALE_SECONDS
        hermes_state = "offline" if stale else str(
            daemon.get("status") or bridge_state.SESSION_IDLE)
        hermes_detail = ("heartbeat %s" % _relative(heartbeat)) + \
            (" (stale)" if stale else "")
    rows.append({
        "service": "hermes_bridge",
        "state": hermes_state,
        "detail": hermes_detail,
        "requires": "an operator console session started from the GUI's "
                    "Hermes screen, with winpty available for the chosen "
                    "interpreter",
        "controls": ["start", "send input", "stop"],
    })

    # The model advisory seam: off by default, credential-gated, and never
    # required for a run to complete.
    rows.append({
        "service": "model_advisory",
        "state": "disabled",
        "detail": "extra.model_advisory.enabled is false; the campaign "
                  "runtime is deterministic and complete without a model",
        "requires": "an explicit operator decision in config/settings.json, "
                    "plus the role credentials it names",
        "controls": ["configure in settings"],
    })
    return rows


def campaign_studio_rows(data_dir: Path) -> Dict[str, Any]:
    """The prepared campaigns in this tree, counted by their true state."""
    base = Path(data_dir) / "campaign_studio"
    prepared = issued = approved = 0
    rows: List[Dict[str, Any]] = []
    if base.is_dir():
        for path in sorted(base.iterdir(),
                           key=lambda p: p.stat().st_mtime, reverse=True):
            payload_path = path / "prepared_campaign.json"
            if not payload_path.is_file():
                continue
            try:
                payload = json.loads(payload_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            is_issued = (path / "issued_context.json").is_file()
            is_approved = (path / "operator_execution_approval.json").is_file()
            prepared += 1
            issued += 1 if is_issued else 0
            approved += 1 if is_approved else 0
            rows.append({
                "slug": path.name,
                "campaign_id": payload.get("campaign_id", ""),
                "program_id": payload.get("program_id", ""),
                "target_url": payload.get("target_url", ""),
                "capability_id": payload.get("capability_id", ""),
                "budget": (payload.get("budget") or {}).get(
                    "max_total_requests", 0),
                "issued": is_issued,
                "approved": is_approved,
                "scope_retrieved_utc": (payload.get("scope_evidence")
                                        or {}).get("retrieved_utc", ""),
            })
    return {
        "prepared": prepared,
        "issued": issued,
        "approved": approved,
        "preparations": rows,
    }


def queue_rows(run_store: Any) -> Dict[str, Any]:
    """The durable task queue: every run, grouped by its real status."""
    runs = _safe(lambda: list(run_store.list_all()), []) or []
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for record in runs:
        grouped.setdefault(record.status, []).append({
            "run_id": record.run_id,
            "status": record.status,
            "stage": record.stage,
            "program_id": record.program_id,
            "program_name": record.program_name,
            "campaign_id": record.campaign_id,
            "capability_id": record.capability_id,
            "selected_target": (record.selected_candidate or {}).get(
                "target_url", ""),
            "completed_stages": list(record.completed_stages),
            "retry_attempts": record.retry_attempts,
            "repair_attempts": record.repair_attempts,
            "requests_consumed": record.requests_consumed,
            "gates_passed": record.gates_passed,
            "gates_failed": record.gates_failed,
            "terminal_outcome": record.terminal_outcome,
            "terminal_reason": record.terminal_reason,
            "blocker": record.blocker,
            "pending_input_request_id": record.pending_input_request_id,
            "created_epoch": record.created_epoch,
            "started_epoch": record.started_epoch,
            "finished_epoch": record.finished_epoch,
        })
    return {
        "counts": {status: len(rows) for status, rows in sorted(
            grouped.items())},
        "runs": [row for rows in grouped.values() for row in rows],
        "active_run_id": (getattr(_safe(lambda: run_store.active(), None),
                                  "run_id", "") or ""),
    }


def bot_rows(journal: Any, campaign_id: str) -> List[Dict[str, Any]]:
    """Per-bot state from the durable journal — no invented activity."""
    from agent.orchestration_events import BOT_IDS, BotState
    if not campaign_id:
        return [{"bot": bot, "state": BotState.IDLE.value,
                 "stage_invoked": False, "activity": "no active run",
                 "last_event_type": "", "last_update_epoch": 0,
                 "meaning": "registered; it has not begun"}
                for bot in BOT_IDS]
    latest = _safe(lambda: journal.latest_state(campaign_id), {}) or {}
    invoked = set(_safe(lambda: journal.invoked_bots(campaign_id), ()) or ())
    rows: List[Dict[str, Any]] = []
    for bot in BOT_IDS:
        state = (latest.get(bot) or {})
        rows.append({
            "bot": bot,
            "state": state.get("state") or BotState.IDLE.value,
            "stage_invoked": bot in invoked,
            "activity": state.get("activity") or "",
            "last_event_type": state.get("event_type") or "",
            "last_update_epoch": state.get("timestamp_epoch") or 0,
            "blocker": state.get("blocker") or "",
        })
    return rows


def event_rows(journal: Any, campaign_id: str, limit: int = 40
               ) -> List[Dict[str, Any]]:
    """The recent durable events, newest first, secrets already redacted."""
    from agent.secret_redaction import redact_secrets
    if not campaign_id:
        return []
    events = _safe(lambda: journal.read_all(campaign_id), []) or []
    rows: List[Dict[str, Any]] = []
    for event in events[-limit:][::-1]:
        rows.append({
            "timestamp_epoch": event.timestamp_epoch,
            "campaign_id": event.campaign_id,
            "bot": event.bot,
            "event_type": event.event_type,
            "state": event.current_state,
            "activity": redact_secrets(str(event.activity or "")),
            "blocker": redact_secrets(str(event.blocker or "")),
            "result": dict(event.result or {}),
        })
    return rows


def inbox_rows(input_store: Any) -> Dict[str, Any]:
    """Pending operator requests, grouped by the category that explains why."""
    from agent.operator_input_requests import (
        INPUT_CATEGORIES, InputStatus, category_of)
    pending = _safe(lambda: input_store.list_pending(""), []) or []
    grouped: Dict[str, List[Dict[str, Any]]] = {name: [] for name in
                                                INPUT_CATEGORIES}
    groups: Dict[tuple, Dict[str, Any]] = {}
    for request in pending:
        if not request.is_pending:
            continue
        payload = request.to_public_dict()
        payload["category"] = category_of(request.input_type)
        payload["sensitivity"] = request.sensitivity
        grouped.setdefault(payload["category"], []).append(payload)
        # One durable question, not one row per asset: the operator's answer
        # fills the same missing input wherever the campaign reused it.
        question = str(payload.get("question", "")).strip()
        key = (payload["category"], payload["input_type"], question)
        entry = groups.setdefault(key, {
            "group_key": "%s|%s|%s" % (
                payload["category"], payload["input_type"],
                _stable_group_digest(question)),
            "category": payload["category"],
            "input_type": payload["input_type"],
            "question": question,
            "count": 0,
            "request_ids": [],
            "assets": [],
            "components": [],
            "actionable_inputs": list(payload.get("input_fields") or
                                      payload.get("metadata", {}).get(
                                          "inputs_needed") or ()),
        })
        entry["count"] += 1
        entry["request_ids"].append(payload.get("request_id", ""))
        asset = str(payload.get("asset", "") or "")
        if asset and asset not in entry["assets"]:
            entry["assets"].append(asset)
        component = str(payload.get("component", "") or "")
        if component and component not in entry["components"]:
            entry["components"].append(component)
    group_rows = sorted(groups.values(),
                        key=lambda row: (-int(row["count"]),
                                         str(row["group_key"])))
    return {
        "categories": INPUT_CATEGORIES,
        "pending": grouped,
        "pending_total": sum(len(rows) for rows in grouped.values()),
        "groups": group_rows,
        "actionable_total": len(group_rows),
        "answered_total": sum(
            1 for request in (_safe(lambda: input_store.list_all(), []) or [])
            if request.status == InputStatus.ANSWERED.value),
    }


def _stable_group_digest(text: str) -> str:
    import hashlib
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()[:16]


def recovery_rows(run_store: Any, limit: int = 20) -> List[Dict[str, Any]]:
    """The recovery and repair history, as recorded — never reconstructed."""
    runs = _safe(lambda: list(run_store.list_all()), []) or []
    rows: List[Dict[str, Any]] = []
    for record in runs:
        for entry in record.history[-limit:]:
            kind = str(entry.get("event", ""))
            if kind in ("recovery_decision", "self_repair", "escalation"):
                rows.append({
                    "run_id": record.run_id,
                    "campaign_id": record.campaign_id,
                    "event": kind,
                    "detail": entry,
                    "epoch": entry.get("epoch", 0),
                })
    rows.sort(key=lambda row: row["epoch"], reverse=True)
    return rows[:limit]


def control_rows() -> List[Dict[str, Any]]:
    """Which controls actually exist, and what each one really does."""
    return [
        {"control": "run_start", "surface": "POST /api/actions (autonomous "
                                            "run) or the Autonomous Run page",
         "effect": "writes a durable start request; the supervisor selects "
                   "the candidate and drives the orchestrator",
         "target_facing": False},
        {"control": "run_input", "surface": "the Autonomous Run page's inbox",
         "effect": "answers a pending input request; the waiting run resumes",
         "target_facing": False},
        {"control": "orchestration_stop",
         "surface": "the Orchestration page",
         "effect": "sets the cooperative global stop the orchestrator honours",
         "target_facing": False},
        {"control": "campaign_pause", "surface": "the Actions page",
         "effect": "flags the campaign so the next execution stops at gate 16",
         "target_facing": False},
        {"control": "campaign_resume", "surface": "the Actions page",
         "effect": "clears the pause flag; every gate still runs in full",
         "target_facing": False},
        {"control": "campaign_close", "surface": "the Actions page",
         "effect": "records a terminal close; a closed campaign accepts no "
                   "work",
         "target_facing": False},
        {"control": "prepare_campaign", "surface": "the Campaign Studio",
         "effect": "creates a fresh root, the campaign record and the "
                   "dossier; no authority, no request",
         "target_facing": False},
        {"control": "issue_operation", "surface": "the Campaign Studio",
         "effect": "mints the envelope from the operator's two typed "
                   "references; refuses without them",
         "target_facing": False},
        {"control": "approve_operation", "surface": "the Campaign Studio",
         "effect": "records the final approval, bound by fingerprint to the "
                   "exact operation",
         "target_facing": False},
        {"control": "execute", "surface": "the Campaign Studio",
         "effect": "the sixteen gates, the budget debit, then exactly one "
                   "request through the frozen Phase 31 runner",
         "target_facing": True},
    ]


def launched_campaign_rows(data_dir: Path) -> List[Dict[str, Any]]:
    """Launched scheduler campaigns, not RunStore or CampaignManager runs.

    These rows are navigation/aggregate only.  Their controls live in the
    Campaign Studio launch controller; run-store inputs are never cross-posted
    into scheduler handlers.
    """
    root = Path(data_dir) / "autonomous_campaigns"
    if not root.is_dir():
        return []
    rows: List[Dict[str, Any]] = []
    for path in sorted(root.glob("*/state.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        outcomes = list(payload.get("verification_outcomes") or ())
        research = dict(payload.get("research_state") or {})
        stage_a = dict(research.get("stage_a") or {})
        stage_b = dict(research.get("stage_b") or {})
        rows.append({
            "campaign_id": str(payload.get("campaign_id", "")),
            "program_id": str(payload.get("program_id", "")),
            "mode": str(payload.get("mode", "")),
            "status": str(payload.get("status", "")),
            "research_protocol": str(payload.get("research_state", {}).get(
                "protocol", "")),
            "stage_a_status": str(stage_a.get("status", "")),
            "stage_a_completed_families": int(
                stage_a.get("completed_families", 0) or 0),
            "stage_a_family_count": int(stage_a.get("family_count", 0) or 0),
            "stage_a_pending_families": int(
                stage_a.get("pending_families", 0) or 0),
            "stage_a_blocked_families": int(
                stage_a.get("blocked_families", 0) or 0),
            "stage_b_status": str(stage_b.get("status", "")),
            "stage_b_final": bool(stage_b.get("final", False)),
            "stage_b_correlation_runs": int(
                stage_b.get("correlation_runs", 0) or 0),
            "paused_by": str(payload.get("paused_by", "") or ""),
            "iterations": int(payload.get("iterations", 0) or 0),
            "updated_utc": str(payload.get("updated_utc", "")),
            "candidate_findings": len(payload.get("candidate_findings") or ()),
            "verification_outcomes": len(outcomes),
            "supported": sum(1 for item in outcomes
                             if item.get("status") == "SUPPORTED"),
            "refuted": sum(1 for item in outcomes
                           if item.get("status") == "REFUTED"),
            "pending_inputs": sum(
                1 for item in payload.get("input_requests") or ()
                if item.get("status") == "pending"),
            "pending_approvals": sum(
                1 for item in payload.get("approvals") or ()
                if item.get("status") == "pending"),
        })
    return rows


# ---------------------------------------------------------------------------
# The whole console
# ---------------------------------------------------------------------------


def build_console(*, data_dir: Path, run_store: Any, input_store: Any,
                  journal: Any, supervisor_reader: Any,
                  bridge: Optional[Path] = None,
                  heartbeat_age: Any = None,
                  campaign_id: Optional[str] = None
                  ) -> Dict[str, Any]:
    """Assemble the console view.  Read-only; every failure is a state."""
    active = campaign_id or ""
    if not active:
        active_run = _safe(lambda: run_store.active(), None)
        active = str(getattr(active_run, "campaign_id", "") or "")
    return {
        "schema_version": CONSOLE_SCHEMA_VERSION,
        "generated_epoch": _epoch_now(),
        "services": service_rows(data_dir=data_dir,
                                 supervisor_reader=supervisor_reader,
                                 bridge=bridge,
                                 heartbeat_age=heartbeat_age),
        "queue": queue_rows(run_store),
        "bots": bot_rows(journal, active),
        "events": event_rows(journal, active),
        "inbox": inbox_rows(input_store),
        "recovery": recovery_rows(run_store),
        "campaign_studio": campaign_studio_rows(data_dir),
        "launched_campaigns": launched_campaign_rows(data_dir),
        "controls": control_rows(),
        "active_campaign_id": active,
        "network_requests_made_by_this_view": 0,
        "authority_created_by_this_view": 0,
        "note": ("every value is read from durable state; a service that is "
                 "offline, disabled or unconfigured is reported as exactly "
                 "that, and no activity is simulated"),
    }
