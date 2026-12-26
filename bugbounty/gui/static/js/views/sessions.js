/** views/sessions.js — bounded autonomy sessions. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Sessions",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Sessions",
      "Bounded-autonomy records under data/campaigns. A session pins the autonomy level, the request budget and the stop reason. It is a record of what was permitted — never itself a permission.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/sessions");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const sessions = rows(payload, "sessions");
    holder.innerHTML = "";

    if (!sessions.length) {
      holder.append(c.empty("No sessions persisted",
        "No bounded-autonomy session record exists under data/campaigns. A session is written when a campaign is registered; none was invented here."));
      return;
    }

    const consumed = sessions.reduce((sum, row) => sum + (row.requests_consumed || 0), 0);
    const budget = sessions.reduce((sum, row) => sum + (row.max_total_requests || 0), 0);
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Sessions", payload.count ?? sessions.length, "bounded-autonomy records"),
      c.metric("Requests consumed", consumed, "across all sessions"),
      c.metric("Total budget", budget, "sum of declared ceilings"),
      c.metric("With envelope", sessions.filter((row) => row.envelope_id).length, "bound to a received envelope", "accent")));

    holder.append(c.table(
      [
        {key: "campaign_id", label: "Campaign", mono: true},
        {key: "program_id", label: "Program", mono: true},
        {key: "capability_id", label: "Capability", mono: true},
        {key: "objective", label: "Objective", mono: true},
        {key: "autonomy_level", label: "Autonomy", mono: true},
        {key: "requests_consumed", label: "Used", numeric: true},
        {key: "max_total_requests", label: "Budget", numeric: true},
        {key: "envelope_id", label: "Envelope", render: (row) => row.envelope_id
          ? c.badge(c.truncate(row.envelope_id, 16), "ok") : c.badge("none", "warn")},
        {key: "stop_reason", label: "Stop reason", render: (row) =>
          row.stop_reason ? c.badge(row.stop_reason, "warn") : c.badge("—", "neutral")},
      ],
      sessions,
      {onRowClick: (row) => c.openDrawer(`Session ${row.campaign_id}`, [
        c.propertiesCard("Session record", row),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · a session record is not an authorization"})),
      ])}));

    if (payload.note) {
      holder.append(c.el("div", {class: "bbh-card", style: "margin-top:16px"},
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
            c.el("span", {text: ` · ${payload.note}`})))));
    }
  },
};
