/**
 * views/console.js — the operator console: one truthful view of the system.
 *
 * WHAT THIS SCREEN IS, HONESTLY:
 *
 * Every value is read from durable state through /api/console: the services
 * with their true states (a service that is offline, disabled or
 * unconfigured is shown as exactly that, with the prerequisite that would
 * change it), the durable task queue, the bots as the journal recorded them,
 * the recent events, the pending operator requests grouped by what they are,
 * the recovery and repair history, and which controls actually exist.
 *
 * WHAT IT IS NOT: it simulates no activity, invents no progress, and never
 * renders an idle bot as a busy one. An empty section is an empty section,
 * and the page says so rather than filling the space.
 */

import {get, post} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

const SERVICE_STATES = {
  running: "ok",
  online: "ok",
  offline: "warn",
  disabled: "neutral",
  failed: "danger",
};

const BOT_LABELS = {
  recon: "ReconBot",
  exploit: "ExploitBot",
  solver: "SolverBot",
  guardian: "Guardian",
};

const POLL_MS = 5000;

export default {
  title: "Operator Console",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Operator Console",
      "One view of the actual system: services with their true states, the durable task queue, the bots as the journal recorded them, the recent events, the pending operator requests, and the recovery history. Every value comes from persisted state.",
      [c.button("Refresh", {icon: "replay", small: true,
        onClick: () => this.render(container, params, ctx)})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/console");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }
    holder.innerHTML = "";
    renderServices(holder, payload);
    renderQueue(holder, payload);
    renderBots(holder, payload, ctx);
    renderLaunched(holder, payload, ctx);
    renderInbox(holder, payload, ctx);
    renderEvents(holder, payload);
    renderRecovery(holder, payload);
    renderStudio(holder, payload, ctx);
    renderControls(holder, payload);

    // The console polls: it is the screen an operator keeps open. A failed
    // poll leaves the last truthful render in place, and the timer stops
    // when the operator navigates away.
    const poll = setInterval(async () => {
      if (!document.body.contains(holder)) {
        clearInterval(poll);
        return;
      }
      try {
        const fresh = await get("/api/console");
        holder.innerHTML = "";
        renderServices(holder, fresh);
        renderQueue(holder, fresh);
        renderBots(holder, fresh, ctx);
        renderLaunched(holder, fresh, ctx);
        renderInbox(holder, fresh, ctx);
        renderEvents(holder, fresh);
        renderRecovery(holder, fresh);
        renderStudio(holder, fresh, ctx);
        renderControls(holder, fresh);
      } catch { /* the last truthful render stays */ }
    }, POLL_MS);
  },
};

function tone(state) {
  return SERVICE_STATES[state] || "neutral";
}

function ago(epoch) {
  if (!epoch) return "—";
  return c.relativeTime(Number(epoch) * 1000);
}

// ---------------------------------------------------------------------------

function renderServices(holder, payload) {
  const services = rows(payload, "services");
  holder.append(c.section("Services", c.card(
    "What is actually running", c.table([
      {key: "service", label: "Service", mono: true},
      {key: "state", label: "State", render: (row) => c.badge(row.state, tone(row.state))},
      {key: "detail", label: "Detail", render: (row) => c.truncate(row.detail, 70)},
      {key: "requires", label: "Needs", render: (row) => c.truncate(row.requires || "—", 60)},
    ], services))));
}

function renderQueue(holder, payload) {
  const queue = payload.queue || {};
  const counts = queue.counts || {};
  const summary = Object.keys(counts).length
    ? Object.entries(counts).map(([status, count]) => `${status}: ${count}`).join(" · ")
    : "no runs";
  const table = c.table([
    {key: "run_id", label: "Run", mono: true, render: (row) => c.truncate(row.run_id, 34)},
    {key: "status", label: "Status", render: (row) => c.badge(row.status, tone(row.status))},
    {key: "stage", label: "Stage"},
    {key: "program_name", label: "Program"},
    {key: "selected_target", label: "Target", mono: true, render: (row) => c.truncate(row.selected_target || "—", 44)},
    {key: "retries", label: "Retries", render: (row) => String(row.retry_attempts)},
    {key: "repairs", label: "Repairs", render: (row) => String(row.repair_attempts)},
    {key: "requests_consumed", label: "Requests"},
    {key: "blocker", label: "Blocker", render: (row) => c.truncate(row.blocker || "—", 44)},
    {key: "created", label: "Created", render: (row) => ago(row.created_epoch)},
  ], queue.runs || []);
  holder.append(c.section("Task queue (durable)", c.card(summary,
    (queue.runs || []).length ? table
      : c.empty("No runs yet", "A run appears here when you start one from the Autonomous Run screen; its record is durable and survives a restart."))));
}

function consoleLabel(kind, name) {
  if (kind === "credential_reference") {
    return "credential reference name (e.g. credential-ref-my-program)";
  }
  if (kind === "budget_authorization") {
    return "total requests to authorize";
  }
  return `the ${name}`;
}

function renderBots(holder, payload, ctx) {
  const bots = rows(payload, "bots");
  const cards = bots.map((bot) => c.card(
    BOT_LABELS[bot.bot] || bot.bot,
    c.keyValue([
      ["state", bot.state, {mono: false}],
      ["stage invoked", bot.stage_invoked ? "yes" : "no"],
      ["activity", bot.activity || "—", {break: true}],
      ["last event", bot.last_event_type || "—"],
      ["blocker", bot.blocker || "—", {break: true}],
      ["last update", ago(bot.last_update_epoch)],
    ])));
  holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4", style: "margin-bottom:12px"},
    c.metric("Bots", String(bots.length), "registered for this run"),
    ...cards.length ? cards : [c.empty("No bot state", "The journal has recorded nothing for this campaign yet.")]));
}

function renderInbox(holder, payload, ctx) {
  const inbox = payload.inbox || {};
  const categories = inbox.categories || [];
  const groups = categories.map((category) => {
    const requests = (inbox.pending || {})[category] || [];
    const body = requests.length
      ? c.table([
          {key: "component", label: "From"},
          {key: "stage", label: "Stage"},
          {key: "question", label: "What is asked", render: (row) => c.truncate(row.question, 70)},
          {key: "reason", label: "Why", render: (row) => c.truncate(row.reason, 60)},
          {key: "sensitivity", label: "Sensitivity", render: (row) => c.badge(row.sensitivity, row.sensitivity === "secret_reference" ? "warn" : "neutral")},
          // The answer field lives HERE, on the console the operator watches:
          // sending them to another screen to answer a parked campaign is
          // what made the credential flow unusable in practice.  The reference
          // is the one value these questions name, and the label says the
          // reference NAME rather than the credential, because the campaign
          // refuses a secret-shaped answer by design.
          {key: "answer", label: "", render: (row) => {
              const named = (row.inputs_needed || []).length
                ? (row.inputs_needed || [])
                : [row.question_kind || "answer"];
              const wrap = c.el("div", {style: "display:flex;gap:6px"});
              for (const name of named) {
                wrap.append(c.input(consoleLabel(row.question_kind, name), "",
                  {attrs: {name: `answer-${row.request_id}-${name}`}}));
              }
              wrap.append(c.button("Answer", {small: true, variant: "primary",
                onClick: async () => {
                  const answers = {};
                  for (const name of named) {
                    const input = wrap.querySelector(
                      `input[name="answer-${row.request_id}-${name}"]`);
                    answers[name] = input ? input.value : "";
                  }
                  try {
                    await post("/api/actions",
                      {action: "launch_answer_input",
                       campaign_id: row.campaign_id || row.run_id,
                       request_id: row.request_id, answers});
                    if (ctx && ctx.refresh) ctx.refresh();
                    else if (ctx && ctx.router) ctx.router.go("console");
                  } catch (err) {
                    // The refusal is surfaced by the console's own error state
                    // on the next refresh; nothing is stored on failure.
                    if (ctx && ctx.refresh) ctx.refresh();
                  }
                }}));
              return wrap;
            }},
        ], requests)
      : c.el("div", {class: "bbh-small bbh-muted", text: "nothing pending"});
    return c.card(category.replace("_", " "), body);
  });
  holder.append(c.section(`Operator inbox (${inbox.pending_total || 0} pending)`,
    c.el("div", {class: "bbh-grid", "data-cols": "3"},
      ...groups,
      c.el("div", {class: "bbh-small bbh-muted",
        text: "Answer here: an input fills a research value the planner refused to invent, and a credential answer names the opaque reference the credential is stored under -- the credential itself is never accepted, stored or echoed by the campaign."}))));
}

function renderEvents(holder, payload) {
  const events = rows(payload, "events");
  holder.append(c.section("Recent events (durable journal)",
    c.card("What actually happened, newest first",
      events.length ? c.table([
        {key: "timestamp_epoch", label: "When", render: (row) => ago(row.timestamp_epoch)},
        {key: "bot", label: "Component"},
        {key: "event_type", label: "Event", render: (row) => c.badge(row.event_type, "neutral")},
        {key: "state", label: "State"},
        {key: "activity", label: "Activity", render: (row) => c.truncate(row.activity, 70)},
        {key: "blocker", label: "Blocker", render: (row) => c.truncate(row.blocker || "—", 50)},
      ], events) : c.empty("No events yet", "The journal records what the orchestrator actually did; an empty journal is an empty journal."))));
}

function renderRecovery(holder, payload) {
  const rowsOut = rows(payload, "recovery");
  holder.append(c.section("Recovery and repair history",
    c.card("What was decided and what was verified",
      rowsOut.length ? c.table([
        {key: "epoch", label: "When", render: (row) => ago(row.epoch)},
        {key: "run_id", label: "Run", mono: true, render: (row) => c.truncate(row.run_id, 30)},
        {key: "event", label: "Event", render: (row) => c.badge(row.event, "neutral")},
        {key: "detail", label: "Detail", render: (row) => c.truncate(JSON.stringify(row.detail || {}), 90)},
      ], rowsOut) : c.empty("Nothing to recover", "No recovery decision, repair or escalation has been recorded for the runs in this data tree."))));
}

function renderLaunched(holder, payload, ctx) {
  const campaigns = payload.launched_campaigns || [];
  holder.append(c.section("Launched campaigns",
    c.card("The real scheduler/supervisor path — open a campaign to operate it",
      campaigns.length ? c.table([
        {key: "campaign_id", label: "Campaign", mono: true,
          render: (row) => c.truncate(row.campaign_id, 32)},
        {key: "status", label: "Status", render: (row) =>
          c.badge(row.status, row.status === "completed" ? "ok"
            : String(row.status).startsWith("awaiting") ? "warn" : "neutral")},
        {key: "stage_a", label: "Stage A — families", render: (row) =>
          row.research_protocol
            ? `${row.stage_a_completed_families}/${row.stage_a_family_count} · ${row.stage_a_status} · ${row.stage_a_pending_families} pending / ${row.stage_a_blocked_families} blocked`
            : "legacy campaign"},
        {key: "stage_b", label: "Stage B — correlation", render: (row) =>
          row.research_protocol
            ? `${row.stage_b_status} · ${row.stage_b_correlation_runs} passes${row.stage_b_final ? " · final" : ""}`
            : "—"},
        {key: "candidate_findings", label: "Candidates"},
        {key: "verification_outcomes", label: "Verification outcomes",
          render: (row) => `${row.verification_outcomes} (${row.supported} supported / ${row.refuted} refuted)`},
        {key: "pending", label: "Needs operator", render: (row) =>
          `${row.pending_inputs} inputs / ${row.pending_approvals} approvals`},
        {key: "open", label: "", render: (row) => c.button("Open", {small: true,
          onClick: () => ctx.router.go("campaign-studio",
            {campaignId: row.campaign_id})})},
      ], campaigns) : c.empty("No launched campaigns",
        "Start one from Campaign Studio; its real scheduler state, findings and verification outcomes will appear here."))));
}

function renderStudio(holder, payload, ctx) {
  const studio = payload.campaign_studio || {};
  const preps = studio.preparations || [];
  holder.append(c.section("Campaign Studio",
    c.card(`Prepared: ${studio.prepared || 0} · issued: ${studio.issued || 0} · approved: ${studio.approved || 0}`,
      preps.length ? c.table([
        {key: "slug", label: "Root", mono: true, render: (row) => c.truncate(row.slug, 40)},
        {key: "campaign_id", label: "Campaign", mono: true, render: (row) => c.truncate(row.campaign_id, 26)},
        {key: "target_url", label: "Target", mono: true, render: (row) => c.truncate(row.target_url, 40)},
        {key: "budget", label: "Budget"},
        {key: "issued", label: "Issued", render: (row) => c.badge(row.issued ? "yes" : "no", row.issued ? "ok" : "neutral")},
        {key: "approved", label: "Approved", render: (row) => c.badge(row.approved ? "yes" : "no", row.approved ? "ok" : "neutral")},
        {key: "open", label: "", render: (row) => c.button("Open", {small: true,
          onClick: () => {
            if (ctx && ctx.router) ctx.router.go("campaign-studio", {programId: row.program_id, slug: row.slug});
          }})},
      ], preps) : c.empty("Nothing prepared", "Prepare a campaign from the Campaign Studio; it appears here with its issued and approved state."))));
}

function renderControls(holder, payload) {
  const controls = rows(payload, "controls");
  holder.append(c.section("Controls",
    c.card("What this system can actually do, and where",
      c.table([
        {key: "control", label: "Control", mono: true},
        {key: "surface", label: "Where", render: (row) => c.truncate(row.surface, 44)},
        {key: "effect", label: "What it does", render: (row) => c.truncate(row.effect, 80)},
        {key: "target_facing", label: "Target-facing", render: (row) => c.badge(
          row.target_facing ? "yes" : "no", row.target_facing ? "danger" : "neutral")},
      ], controls))));
}
