/**
 * views/orchestration.js — the orchestration dashboard.
 *
 * Shows the four internal bots (ReconBot, ExploitBot, SolverBot, Guardian),
 * their real runtime states, the campaign's terminal outcome, its blockers,
 * and the timestamped event stream — read from the orchestrator's durable
 * event journal.
 *
 * WHAT THIS VIEW IS, HONESTLY:
 *
 * The four bots are internal Python modules. The installed Hermes has no
 * mechanism to register arbitrary Python classes as native agents (its
 * subagents are model-based instances spawned via delegation), so this view
 * does NOT present them as Hermes agents. The API says so
 * (`native_agent_registration_supported: false`) and so does this screen.
 *
 * Every field comes from the journal the orchestrator wrote through the
 * existing gates. This view issues no target request and creates no
 * authority; the only write it performs is a stop REQUEST, which the
 * orchestrator polls before its next transition. The authoritative control
 * path remains the CLI.
 *
 * UPDATE DISCIPLINE — same rule as the Hermes console:
 *
 * The poll rebuilds NOTHING the operator can interact with. Bot cards, the
 * event stream and the campaign selector are created once in render() and
 * updated in place. A refresh or a reconnect must not destroy typed input.
 */

import {get, post} from "../api.js";
import * as c from "../components.js";

const POLL_MS = 2000;
const EVENT_LIMIT = 200;

/** Human label for a bot id. */
const BOT_LABELS = {
  recon: "ReconBot",
  exploit: "ExploitBot",
  solver: "SolverBot",
  guardian: "Guardian",
};

/** What each bot is for, in one line. Mirrors the server's `_BOT_ROLES`. */
const BOT_PURPOSE = {
  recon: "Authorized program & attack-surface research (offline, read-only)",
  exploit: "Controlled validation of eligible candidates",
  solver: "Evidence analysis, classification, blocker resolution",
  guardian: "Scope, authorization, budget and stop enforcement",
};

/** Tone for a bot state. */
function toneForState(state) {
  switch (state) {
    case "completed": return "ok";
    case "running": return "info";
    case "waiting_for_approval": return "warn";
    case "blocked": return "bad";
    case "failed": return "bad";
    case "paused": return "warn";
    case "cancelled": return "muted";
    default: return "muted";
  }
}

function formatEpoch(value) {
  const n = Number(value);
  if (!n) return "—";
  return new Date(n * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export const orchestration = {
  title: "Orchestration",

  async render(container, params, ctx) {
    const state = {
      campaignId: params.campaignId || ctx?.query?.get("campaign") || "",
      cursor: 0,
      events: [],
      campaigns: [],
      stopBusy: false,
      error: null,
    };

    const head = c.pageHead(
      "Orchestration",
      "The four internal bots, their real states, the campaign outcome and its blockers — read from the orchestrator's durable event journal.");

    const selector = c.select([], "", {id: "orch-campaign"});
    const botsGrid = c.el("div", {class: "grid grid-4"});
    const outcome = c.el("div", {});
    const blockers = c.el("div", {});
    const stream = c.el("div", {});
    const stopButton = c.button("Request stop", {id: "orch-stop"});
    const refreshButton = c.button("Refresh", {id: "orch-refresh"});

    const actions = c.toolbar(refreshButton, stopButton);

    const layout = c.el("div", {class: "stack"},
      c.card("Campaign", c.el("div", {}, selector)),
      c.card("Campaign outcome", outcome),
      c.card("The four bots", botsGrid),
      c.card("Blockers", blockers),
      c.card("Event stream", c.el("div", {class: "stack"}, stream)));

    container.replaceChildren(head, c.el("div", {class: "stack"}, actions, layout));

    stopButton.addEventListener("click", async () => {
      if (!state.campaignId) {
        state.error = "Select a campaign first.";
        return;
      }
      state.stopBusy = true;
      stopButton.disabled = true;
      try {
        await post("/api/orchestration/stop",
                   {requested_by: "operator-dashboard"},
                   {query: {campaign_id: state.campaignId}});
        await load();
      } catch (err) {
        state.error = err.message;
      } finally {
        state.stopBusy = false;
        stopButton.disabled = false;
      }
    });
    refreshButton.addEventListener("click", () => load());
    selector.addEventListener("change", () => {
      state.campaignId = selector.value;
      state.cursor = 0;
      state.events = [];
      stream.replaceChildren();
      load();
    });

    /** Fill the campaign selector from the parameterless view. */
    async function loadCampaigns() {
      const view = await get("/api/orchestration/state");
      state.campaigns = view.campaigns || [];
      selector.replaceChildren(
        ...state.campaigns.map((entry) =>
          c.el("option", {value: entry.campaign_id},
               `${entry.campaign_id} — ${entry.program_id || "?"}`)));
      if (!state.campaignId && state.campaigns.length === 1) {
        state.campaignId = state.campaigns[0].campaign_id;
        selector.value = state.campaignId;
      }
    }

    /** Update the four bot cards in place. */
    function paintBots(bots) {
      botsGrid.replaceChildren(
        ...Object.keys(BOT_LABELS).map((bot) => {
          const entry = bots[bot] || {};
          const stateValue = entry.state || "idle";
          return c.card(BOT_LABELS[bot], c.el("div", {class: "stack"},
            c.badge(stateValue, toneForState(stateValue), "Bot state"),
            c.keyValue([
              ["Purpose", BOT_PURPOSE[bot]],
              ["Activity", entry.activity || "—"],
              ["Progress", entry.progress === null || entry.progress === undefined
                ? "not measurable" : String(entry.progress)],
              ["Last update", formatEpoch(entry.last_update_epoch)],
              ["Evidence refs", String((entry.evidence_refs || []).length)],
              ["Blocker", entry.blocker || "—"],
            ])));
        }));
    }

    async function load() {
      try {
        if (!state.campaignId) {
          await loadCampaigns();
        }
        if (!state.campaignId) {
          botsGrid.replaceChildren(c.empty(
            "No campaign yet",
            "Run `bbh campaign run <program_id>` to create one. " +
            "This view shows real state, never a placeholder."));
          outcome.replaceChildren(c.el("p", {}, "—"));
          blockers.replaceChildren(c.el("p", {}, "—"));
          stream.replaceChildren(c.el("p", {}, "—"));
          return;
        }

        const [stateView, eventsView] = await Promise.all([
          get("/api/orchestration/state",
              {campaign_id: state.campaignId}),
          get("/api/orchestration/events",
              {campaign_id: state.campaignId, limit: String(EVENT_LIMIT)}),
        ]);

        paintBots(stateView.bots || {});

        const terminal = stateView.terminal_outcome;
        outcome.replaceChildren(c.el("div", {class: "stack"},
          c.badge(terminal || "in progress", terminal ? "ok" : "info",
                  "Recorded terminal outcome"),
          c.keyValue([
            ["Campaign", stateView.campaign_id],
            ["Events recorded", String(stateView.event_count || 0)],
            ["Network requests by this view",
             String(stateView.network_requests_made_by_this_view)],
            ["Authority created by this view",
             String(stateView.authority_created_by_this_view)],
          ])));

        const blockersList = stateView.blockers || [];
        blockers.replaceChildren(blockersList.length
          ? c.el("div", {class: "stack"},
              ...blockersList.map((b) => c.el("div", {class: "stack"},
                c.badge(b.bot, "bad", "Bot"),
                c.el("code", {}, b.blocker || ""),
                c.el("span", {class: "muted"}, formatEpoch(b.timestamp_epoch)))))
          : c.el("p", {class: "muted"}, "No blockers recorded."));

        const rows = eventsView.events || [];
        state.cursor = eventsView.next_cursor;
        stream.replaceChildren(rows.length
          ? c.table(
              ["Time (UTC)", "Bot", "Type", "Activity", "State", "Blocker"],
              rows.map((e) => [
                formatEpoch(e.timestamp_epoch),
                BOT_LABELS[e.bot] || e.bot,
                e.event_type,
                e.activity || "—",
                e.current_state || e.previous_state || "—",
                e.blocker || "—",
              ]))
          : c.el("p", {class: "muted"}, "No events recorded."));

        state.error = null;
      } catch (err) {
        state.error = err.message;
        container.appendChild(c.errorPanel(err, "orchestration"));
      }
    }

    await load();
    const timer = setInterval(() => {
      if (!document.body.contains(container)) {
        clearInterval(timer);
        return;
      }
      load();
    }, POLL_MS);

    return () => clearInterval(timer);
  },
};
