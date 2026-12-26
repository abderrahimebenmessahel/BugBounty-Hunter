/** views/ledger.js — the request ledger and budget of every campaign root. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Request Ledger",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Request Ledger",
      "The request budget of every campaign root, exactly as the reconciliation tool wrote it. Budget may only be set by reconciliation, so this screen reads what persisted and never derives, repairs or asserts a number of its own.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/ledger");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const campaigns = rows(payload, "campaigns");
    const absent = payload.absent_campaigns || [];
    holder.innerHTML = "";

    if (!campaigns.length && !absent.length) {
      holder.append(c.empty("No campaign roots found",
        "No data/campaign_* directory exists in this data tree. No ledger and no budget was invented here."));
      return;
    }

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Campaigns with a ledger", payload.count ?? campaigns.length, "request_ledger.json on disk"),
      c.metric("Requests made", payload.total_requests ?? 0, "sum across ledgers"),
      c.metric("Budget recorded", payload.budget_total ?? 0, "sum of declared ceilings"),
      c.metric("Budget remaining", payload.budget_remaining ?? 0, "sum of recorded balances")));

    if (campaigns.length) {
      holder.append(c.el("div", {style: "margin-top:16px"}, c.table(
        [
          {key: "campaign", label: "Campaign", mono: true},
          {key: "program", label: "Program", mono: true, render: (row) =>
            row.program || row.program_id || c.el("span", {class: "bbh-muted", text: "—"})},
          {key: "requests_made", label: "Requests", numeric: true, render: (row) => numOrAbsent(row.requests_made)},
          {key: "budget_total", label: "Budget", numeric: true, render: (row) => numOrAbsent(row.budget_total)},
          {key: "budget_remaining", label: "Remaining", numeric: true, render: (row) => numOrAbsent(row.budget_remaining)},
          {key: "ledger_date", label: "Reconciled", mono: true, render: (row) =>
            row.ledger_date || c.el("span", {class: "bbh-muted", text: "—"})},
        ],
        campaigns,
        {onRowClick: (row) => c.openDrawer(`Ledger ${row.campaign}`, [
          c.propertiesCard("Persisted ledger", row),
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
            c.el("span", {text: " · a ledger records what was spent; it grants nothing"})),
        ])})));
    } else {
      holder.append(c.empty("No ledger persisted",
        "Every campaign root in this tree is missing its request_ledger.json. An absent ledger is an absence, not a campaign that spent nothing."));
    }

    if (absent.length) {
      holder.append(c.el("div", {class: "bbh-card", style: "margin-top:16px"},
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-section-head"},
            c.el("span", {class: "bbh-section-title", text: `Campaign roots with no ledger (${absent.length})`}),
            c.el("span", {class: "bbh-section-rule"})),
          c.el("div", {class: "bbh-small bbh-muted"},
            c.el("p", {text: "These directories carry no request_ledger.json. They are counted as absent rather than as a zero budget, because no ledger was ever written for them."}),
            c.el("div", {class: "bbh-grid", "data-cols": "3"},
              ...absent.map((name) => c.el("div", {class: "bbh-mono bbh-small", text: name})))),
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")))));
    }

    if (payload.note) {
      holder.append(c.el("div", {class: "bbh-card", style: "margin-top:16px"},
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
            c.el("span", {text: ` · ${payload.note}`})))));
    }
  },
};

/** A field the ledger never wrote shows as absent, never as a fabricated 0. */
function numOrAbsent(value) {
  return value === null || value === undefined
    ? c.el("span", {class: "bbh-muted", text: "—"})
    : String(value);
}
