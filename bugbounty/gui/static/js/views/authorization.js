/**
 * views/authorization.js — the authorization surface across everything.
 *
 * Shows which campaigns have an admitted envelope and which do not, and
 * offers exactly one AUTHORIZED INPUT: receive an envelope issued outside the
 * engine.  The GUI cannot construct, widen, re-issue or extend one — the
 * receive path validates only.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Authorization",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Authorization Center",
      "The difference between “in scope”, “has evidence” and “authorized”. An envelope is the only thing that makes a target-facing action legal, and no envelope exists until the authorization authority issues one outside the engine."));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let campaigns, sessions;
    try {
      [campaigns, sessions] = await Promise.all([
        get("/api/campaigns"), get("/api/sessions"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const campaignRows = rows(campaigns, "campaigns");
    const sessionRows = rows(sessions, "sessions");
    holder.innerHTML = "";

    /* -- the rule, stated first ---------------------------------------- */
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "3"},
      c.card("Scope is not authorization", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "A scope snapshot says an asset may be researched. It grants nothing. Scope interpretation happens once, in the existing validator, and this screen never re-interprets it."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")))),
      c.card("Evidence is not authorization", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "Retained evidence describes what was observed. Historical evidence never becomes authorization for a new request; each acquisition needs its own admitted envelope."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE")))),
      c.card("Only an envelope authorizes", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "An envelope pins one program, one capability, one target set and one budget, with an expiration. It is received, never constructed here."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("AUTHORIZED"))))));

    /* -- campaign authorization table ---------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Campaign authorization state", campaignRows.length
        ? c.table(
          [
            {key: "campaign_id", label: "Campaign", mono: true},
            {key: "program_id", label: "Program", mono: true},
            {key: "capability_id", label: "Capability", mono: true},
            {key: "envelope_id", label: "Envelope", render: (row) => row.envelope_id
              ? c.badge(row.envelope_id, "ok")
              : c.badge("NO ENVELOPE", "warn")},
            {key: "authorized", label: "Authorized", render: (row) => c.badge(row.authorized ? "AUTHORIZED" : "NOT AUTHORIZED", row.authorized ? "ok" : "danger")},
          ],
          campaignRows,
          {onRowClick: (row) => ctx && ctx.router
            ? ctx.router.go("campaign-detail", {campaignId: row.campaign_id}) : null})
        : c.empty("No campaigns to authorize",
          "The campaign registry is empty, so nothing can hold an envelope. Register a campaign first, then receive its envelope."))));

    /* -- bounded sessions budget truth --------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Bounded session budgets", sessionRows.length
        ? c.table(
          [
            {key: "campaign_id", label: "Campaign", mono: true},
            {key: "capability_id", label: "Capability", mono: true},
            {key: "requests_consumed", label: "Consumed", numeric: true},
            {key: "max_total_requests", label: "Budget", numeric: true},
            {key: "stop_reason", label: "Stop reason", render: (row) =>
              row.stop_reason ? c.badge(row.stop_reason, "warn") : c.badge("none", "neutral")},
          ],
          sessionRows)
        : c.empty("No bounded sessions", "No autonomy session records exist under data/campaigns."))));

    /* -- what this screen cannot do ------------------------------------ */
    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("This screen cannot", c.el("ul", {class: "bbh-small"},
        ...["Issue or re-issue an authorization envelope",
            "Widen an envelope's scope, target set or capability",
            "Increase a request budget",
            "Extend an expiration",
            "Treat historical evidence as authorization for a new request"].map((line) => c.el("li", {text: line})),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("AUTHORIZED INPUT"),
          c.el("span", {text: " · receive is the only authorization action offered"}))))));
  },
};
