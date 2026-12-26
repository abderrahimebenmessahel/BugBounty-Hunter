/** views/programs.js — program catalog with scope summaries. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Programs",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Programs & Scope",
      "Persisted bug-bounty programs and their scope surfaces. Selecting a program sets a local UI filter only — it changes what this console displays, never what a campaign is authorized to touch.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/programs");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const programs = rows(payload, "programs");
    holder.innerHTML = "";

    if (!programs.length) {
      holder.append(c.empty("No programs persisted",
        "No program record exists under data/programs. Programs are created by ingestion; none was invented for this screen."));
      return;
    }

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Programs", programs.length, "persisted programs"),
      c.metric("Platforms", new Set(programs.map((row) => row.platform)).size, "ingestion platforms"),
      c.metric("In-scope assets", programs.reduce((sum, row) => sum + (row.in_scope_count || 0), 0), "across all programs"),
      c.metric("Wildcards", programs.reduce((sum, row) => sum + (row.wildcard_count || 0), 0), "wildcard scope entries", "warn")));

    const platforms = [...new Set(programs.map((row) => row.platform))].sort();
    holder.append(c.toolbar(
      c.el("label", {class: "bbh-tiny bbh-muted", text: "Platform"}),
      c.select([{value: "", label: "All platforms"}, ...platforms.map((platform) => ({value: platform, label: platform}))],
        "", {label: "Platform filter", onChange: (value) => rerender(value, scopeSelect.value)}),
      c.el("label", {class: "bbh-tiny bbh-muted", text: "Scope"}),
      c.select([{value: "", label: "Any"}, {value: "has-wildcard", label: "Has wildcard"}, {value: "no-wildcard", label: "No wildcard"}],
        "", {label: "Scope filter", onChange: (value) => rerender(platformSelect.value, value)}),
      c.el("span", {class: "bbh-tiny bbh-muted", id: "program-count"})));

    const platformSelect = holder.querySelector("select");
    const scopeSelect = holder.querySelectorAll("select")[1];
    const listHost = document.createElement("div");
    holder.append(listHost);

    function rerender(platformFilter = "", scopeFilter = "") {
      listHost.innerHTML = "";
      const visible = programs.filter((row) =>
        (!platformFilter || row.platform === platformFilter) &&
        (!scopeFilter || (scopeFilter === "has-wildcard" ? row.wildcard_count > 0 : row.wildcard_count === 0)));
      const counter = document.getElementById("program-count");
      if (counter) counter.textContent = `${visible.length} shown`;
      if (!visible.length) {
        listHost.append(c.empty("No programs match", "No persisted program matches these filters."));
        return;
      }
      listHost.append(c.table(
        [
          {key: "name", label: "Program"},
          {key: "platform", label: "Platform", mono: true},
          {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "active" ? "ok" : "neutral")},
          {key: "in_scope_count", label: "In scope", numeric: true},
          {key: "wildcard_count", label: "Wildcards", numeric: true},
          {key: "excluded_count", label: "Excluded", numeric: true},
          {key: "has_bounty", label: "Bounty", render: (row) => c.badge(row.has_bounty ? "yes" : "no", row.has_bounty ? "ok" : "neutral")},
        ],
        visible,
        {onRowClick: (row) => ctx.router.go("program-detail", {programId: row.program_id})}));
    }
    rerender();
  },
};
