/** views/timeline.js — global event timeline across every persisted source. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

const SOURCE_TONE = {
  live_event_ledger: "trust", campaign_audit: "info", mission_history: "info",
  workflow_audit: "info", memory_integrity: "warn",
};

export default {
  title: "Timeline",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Timeline",
      "Chronological view of every recorded event: live validations, campaign transitions, mission history and integrity checks. Nothing is inferred; absent sources simply do not appear.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/timeline");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const events = rows(payload, "events").map((event) => ({
      ...event,
      timestamp: event.timestamp || (event.epoch ? new Date(event.epoch * 1000).toISOString() : null),
      tone: SOURCE_TONE[event.source] || "info",
    }));

    holder.innerHTML = "";
    if (!events.length) {
      holder.append(c.empty("No events recorded",
        "The live event ledger and audit stores contain no events yet. Events appear here as soon as a campaign or workflow records one."));
      return;
    }

    const sources = [...new Set(events.map((event) => event.source))];
    holder.append(c.toolbar(
      c.select([{value: "", label: "All sources"}, ...sources.map((source) => ({value: source, label: source}))],
        "", {label: "Filter by source", onChange: rerender}),
      c.el("span", {class: "bbh-tiny bbh-muted", text: `${events.length} event(s)`})));

    const listHost = document.createElement("div");
    holder.append(listHost);

    function rerender(filter = "") {
      listHost.innerHTML = "";
      const visible = filter ? events.filter((event) => event.source === filter) : events;
      if (!visible.length) {
        listHost.append(c.empty("No events for this filter", "No recorded event matches the selected source."));
        return;
      }
      listHost.append(c.timeline(visible.map((event) => ({
        timestamp: event.timestamp,
        title: `${event.event_type || event.kind || "event"} · ${event.actor || "—"}`,
        detail: event.detail || event.description || "",
        provenance: event.source === "live_event_ledger" ? "TRUSTED_EVIDENCE" : event.source,
        origin: event.source,
        tone: event.tone,
      }))));
      listHost.append(c.el("div", {style: "margin-top:16px"},
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · events are read verbatim from persisted ledgers; none is generated for display"}))));
    }
    rerender();
  },
};
