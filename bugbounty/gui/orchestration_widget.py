"""Render the orchestration journal as a self-contained Hermes chat widget.

The installed Hermes renders ``::preview{file="…"}`` as a sandboxed iframe
(``sandbox="allow-scripts"``, deliberately **no** ``allow-same-origin``), so the
widget runs in an opaque origin. That has two consequences this module is built
around:

* the widget **cannot fetch** the GUI's JSON — the loopback listener sends no
  ``Access-Control-Allow-Origin`` header, so a cross-origin read from the
  opaque origin is blocked by the browser;
* the frame reads its HTML file **once per mount** (the desktop directive's
  ``useEffect`` depends on ``[path, streaming]``), so there is no file watcher
  and no way for external state to mutate an already-rendered message.

So the honest design is a **snapshot + control surface**: the state is embedded
at render time, and every control button talks back through Hermes' supported
widget channel (``data-hermes-send`` / ``window.hermes.send``), which delivers
the prompt to the agent as a hidden user turn. The agent then runs the real CLI
and re-emits the directive, which mounts a fresh frame with fresh state.

This module is presentation only. It reads the journal the orchestrator wrote;
it performs no network request, creates no authority, and mutates no state. The
``bbh`` CLI remains the authoritative control path.
"""

from __future__ import annotations

import argparse
import json
from html import escape
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from agent.orchestration_events import (
    BOT_IDS, BotState, OrchestrationJournal, journal_dir_for,
)

#: Labels, mirroring the dashboard's ``_BOT_ROLES`` and ``BOT_LABELS``.
BOT_LABELS: Dict[str, str] = {
    "recon": "ReconBot",
    "exploit": "ExploitBot",
    "solver": "SolverBot",
    "guardian": "Guardian",
}

#: What a control button asks the agent to run. These are the established CLI
#: verbs — the widget never invents a control path of its own.
CONTROL_VERBS: Dict[str, str] = {
    "run": "bbh campaign run {program_id}",
    "pause": "bbh campaign pause {campaign_id}",
    "resume": "bbh campaign resume {campaign_id}",
    "close": "bbh campaign close {campaign_id}",
}


def _campaign_ids(journal: OrchestrationJournal,
                  known: Sequence[Mapping[str, Any]]) -> List[str]:
    ids = [c.get("campaign_id") for c in known if c.get("campaign_id")]
    seen = set()
    out: List[str] = []
    for campaign_id in ids:
        if campaign_id in seen:
            continue
        seen.add(campaign_id)
        out.append(campaign_id)
    return out


def _state_payload(journal: OrchestrationJournal, campaign_id: str,
                   program_id: Optional[str]) -> Dict[str, Any]:
    latest = journal.latest_state(campaign_id)
    bots: List[Dict[str, Any]] = []
    for bot in BOT_IDS:
        entry = latest.get(bot) or {}
        bots.append({
            "bot": bot,
            "label": BOT_LABELS[bot],
            "state": entry.get("state") or BotState.IDLE.value,
            "activity": entry.get("activity") or "",
            "progress": entry.get("progress"),
            "blocker": entry.get("blocker") or "",
            "evidence_refs": list(entry.get("evidence_refs") or ()),
            "last_update_epoch": entry.get("timestamp_epoch") or 0,
        })
    return {
        "campaign_id": campaign_id,
        "program_id": program_id,
        "bots": bots,
        "terminal_outcome": journal.terminal_outcome(campaign_id) or "",
        "blockers": journal.blockers(campaign_id),
        "event_count": len(journal.read_all(campaign_id)),
    }


def render_widget(data_dir: str | Path, campaign_id: Optional[str] = None,
                  campaign_meta: Sequence[Mapping[str, Any]] = (),
                  limit_events: int = 40) -> str:
    """Render the journal as a self-contained HTML widget.

    ``campaign_id`` selects one campaign; when it is ``None`` and exactly one
    campaign exists, that one is used. ``campaign_meta`` supplies each
    campaign's ``program_id`` (the manager's ``list_campaigns()`` rows) so the
    ``run`` button can name the program.
    """
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    ids = _campaign_ids(journal, campaign_meta)
    if campaign_id is None:
        if len(ids) != 1:
            payload = {"campaigns": [], "bots": [], "terminal_outcome": "",
                       "blockers": [], "event_count": 0}
        else:
            campaign_id = ids[0]
    if campaign_id is None:
        payload = {"campaigns": [], "bots": [], "terminal_outcome": "",
                   "blockers": [], "event_count": 0}
    else:
        program_id = next(
            (str(c.get("program_id")) for c in campaign_meta
             if c.get("campaign_id") == campaign_id and c.get("program_id")),
            None)
        payload = _state_payload(journal, campaign_id, program_id)

    events = journal.read_all(campaign_id)[:limit_events] if campaign_id else []
    embedded = json.dumps(payload, sort_keys=True)
    event_rows = json.dumps(
        [{"bot": e.bot, "event_type": e.event_type,
          "current_state": e.current_state or e.previous_state,
          "activity": e.activity, "blocker": e.blocker,
          "timestamp_epoch": e.timestamp_epoch} for e in events],
        sort_keys=True)

    controls: List[str] = []
    if payload.get("program_id"):
        controls.append(CONTROL_VERBS["run"].format(
            program_id=payload["program_id"]))
    if payload.get("campaign_id"):
        for key in ("pause", "resume", "close"):
            controls.append(CONTROL_VERBS[key].format(
                campaign_id=payload["campaign_id"]))

    return _TEMPLATE.replace("__STATE__", _json_const(embedded)) \
                    .replace("__EVENTS__", _json_const(event_rows)) \
                    .replace("__CONTROLS__", _json_const(
                        json.dumps(controls))) \
                    .replace("__CAMPAIGN_ID__",
                             escape(str(payload.get("campaign_id") or ""))) \
                    .replace("__OUTCOME__",
                             escape(str(payload.get("terminal_outcome") or ""))) \
                    .replace("__EVENT_COUNT__",
                             escape(str(payload.get("event_count", 0))))


def _json_const(payload: str) -> str:
    """Embed a JSON payload as a JS expression, safely.

    ``</script>`` inside the payload would close the inline script early, so the
    sequence is broken up. The data itself is JSON, not markup.
    """
    return payload.replace("<", "\\u003c").replace(">", "\\u003e") \
                  .replace("&", "\\u0026").replace("</", "<\\/")


_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>BugBounty-Hunter orchestration</title>
<style>
  :root { color-scheme: dark light; }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 14px;
    font-family: var(--font-sans), system-ui, sans-serif;
    font-size: 13px; line-height: 1.45;
    color: var(--foreground); background: transparent;
  }
  h2 { margin: 0 0 2px; font-size: 15px; }
  .sub { color: var(--muted-foreground); font-size: 11px; margin-bottom: 12px; }
  .outcome {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 600;
    background: var(--accent); color: var(--card);
  }
  .outcome.none { background: transparent; color: var(--muted-foreground);
                  border: 1px dashed var(--border); }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .bot {
    border: 1px solid var(--border); border-radius: 10px;
    padding: 10px 11px; background: var(--card);
  }
  .bot h3 { margin: 0 0 6px; font-size: 12.5px; display: flex;
            justify-content: space-between; gap: 8px; align-items: center; }
  .st { font-size: 10px; padding: 1px 7px; border-radius: 999px;
        border: 1px solid var(--border); color: var(--muted-foreground); }
  .kv { display: flex; justify-content: space-between; gap: 10px;
        border-top: 1px solid var(--border); padding: 4px 0; }
  .kv span:first-child { color: var(--muted-foreground); }
  .kv span:last-child { text-align: right; font-variant-numeric: tabular-nums; }
  .blk { margin-top: 6px; padding: 6px 8px; border-radius: 7px;
         background: var(--accent); color: var(--card); font-size: 11px; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0 10px; }
  button {
    font: inherit; font-size: 12px; padding: 6px 12px; border-radius: 8px;
    border: 1px solid var(--border); background: transparent;
    color: var(--foreground); cursor: pointer;
  }
  button:hover { background: var(--accent); color: var(--card);
                 border-color: var(--accent); }
  table { width: 100%; border-collapse: collapse; font-size: 11px;
          font-variant-numeric: tabular-nums; }
  th, td { text-align: left; padding: 4px 6px;
           border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted-foreground); font-weight: 600; }
  .note { margin-top: 12px; padding: 8px 10px; border-radius: 8px;
          border: 1px dashed var(--border);
          color: var(--muted-foreground); font-size: 11px; }
  code { font-family: ui-monospace, monospace; font-size: 11px; }
</style></head>
<body>
  <h2>BugBounty-Hunter orchestration</h2>
  <div class="sub">
    campaign <code>__CAMPAIGN_ID__</code> ·
    <span class="outcome none" id="oc">no terminal outcome</span> ·
    <span id="ec">0</span> events recorded
  </div>

  <div class="controls" id="controls"></div>
  <div class="grid" id="bots"></div>

  <div class="note">
    This widget is a <strong>snapshot plus control surface</strong>. Hermes
    renders a preview once per mount and its sandboxed frame has no
    same-origin access, so it cannot poll the journal itself. Press a control
    to ask the agent to run the real <code>bbh</code> command and re-render
    this widget with fresh state. The live, continuously-refreshing view is
    the operator GUI&rsquo;s <em>System &rarr; Orchestration</em> screen.
  </div>

<script>
const STATE = __STATE__;
const EVENTS = __EVENTS__;
const CONTROLS = __CONTROLS__;

function esc(v) {
  return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;",
            '"': "&quot;", "'": "&#39;"}[c];
  });
}

const oc = document.getElementById("oc");
if (STATE.terminal_outcome) {
  oc.textContent = "outcome: " + STATE.terminal_outcome;
  oc.className = "outcome";
} else {
  oc.textContent = "no terminal outcome yet";
  oc.className = "outcome none";
}
document.getElementById("ec").textContent = STATE.event_count;

const grid = document.getElementById("bots");
if (!STATE.bots.length) {
  grid.innerHTML = '<div class="bot"><h3>No campaign</h3>' +
    '<div class="kv"><span>State</span><span>&mdash;</span></div>' +
    '<div class="kv"><span>Next</span><span>run ' +
    '<code>bbh campaign run &lt;program_id&gt;</code></span></div></div>';
} else {
  grid.innerHTML = STATE.bots.map(function (b) {
    const rows = [
      ["Activity", b.activity || "&mdash;"],
      ["Progress", (b.progress === null || b.progress === undefined)
        ? "not measurable" : String(b.progress)],
      ["Evidence refs", String((b.evidence_refs || []).length)],
      ["Last update", b.last_update_epoch
        ? new Date(b.last_update_epoch * 1000).toISOString()
          .replace("T", " ").slice(0, 19) + "Z" : "&mdash;"],
    ].map(function (r) {
      return '<div class="kv"><span>' + r[0] + '</span><span>' +
        esc(r[1]) + '</span></div>';
    }).join("");
    const blocker = b.blocker
      ? '<div class="blk">' + esc(b.blocker) + '</div>' : "";
    return '<div class="bot"><h3>' + esc(b.label) +
      '<span class="st">' + esc(b.state) + '</span></h3>' + rows + blocker +
      '</div>';
  }).join("");
}

const controls = document.getElementById("controls");
controls.innerHTML = CONTROLS.map(function (cmd) {
  const label = cmd.split(" ")[2] || "run";
  return '<button data-hermes-send="BugBounty-Hunter control: run this ' +
    'command in the repo, then re-render the orchestration widget with the ' +
    'result: ' + cmd.replace(/&/g, "&amp;").replace(/"/g, "&quot;") +
    '">' + esc(label) + '</button>';
}).join("");
</script>
</body></html>
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Write the widget HTML for one campaign (presentation only)."""
    parser = argparse.ArgumentParser(
        description="Render the orchestration journal as a Hermes widget.")
    parser.add_argument("--data-dir", required=True,
                        help="the BugBounty-Hunter data tree")
    parser.add_argument("--campaign-id", default=None)
    parser.add_argument("--out", default=None,
                        help="output path (default: stdout)")
    args = parser.parse_args(argv)

    meta: List[Mapping[str, Any]] = []
    try:
        from bugbounty.gui.runtime import build_backends

        meta = [dict(c) for c in build_backends(
            data_dir=args.data_dir).manager.list_campaigns()]
    except Exception:
        # No manager (empty tree): the widget still renders an honest empty
        # state rather than failing.
        meta = []

    html = render_widget(args.data_dir, args.campaign_id, meta)
    if args.out:
        Path(args.out).write_text(html, encoding="utf-8")
    else:
        print(html)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
