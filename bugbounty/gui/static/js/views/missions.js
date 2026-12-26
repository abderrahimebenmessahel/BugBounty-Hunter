/** views/missions.js — persisted bounded missions and their state history. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Missions",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Missions",
      "Persisted mission records: each one pins a target reference, a request budget and the exact transition history it passed through. A mission's state is a record of decisions already made — it grants nothing new.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/missions");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const missions = rows(payload, "missions");
    holder.innerHTML = "";

    if (!missions.length) {
      holder.append(c.empty("No missions persisted",
        "No mission record exists under data/missions. Missions are written by the planning stage; none was invented for this screen."));
      return;
    }

    const states = new Set(missions.map((row) => row.state));
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Missions", missions.length, "persisted mission records"),
      c.metric("Distinct states", states.size, "states represented"),
      c.metric("Executable", missions.filter((row) => row.state === "executable").length, "state recorded as executable", "warn"),
      c.metric("Total budget", missions.reduce((sum, row) => sum + (row.budget_summary?.max_requests || 0), 0), "sum of declared ceilings")));

    holder.append(c.table(
      [
        {key: "mission_id", label: "Mission id", mono: true},
        {key: "program_id", label: "Program", mono: true},
        {key: "state", label: "State", render: (row) => c.statusBadge(row.state)},
        {key: "target_reference", label: "Target reference", mono: true, render: (row) =>
          c.el("span", {class: "bbh-ellipsis", title: row.target_reference, text: row.target_reference})},
        {key: "max_requests", label: "Budget", numeric: true, render: (row) => String(row.budget_summary?.max_requests ?? "—")},
        {key: "transitions", label: "Transitions", numeric: true, render: (row) => String((row.execution_history || []).length)},
      ],
      missions,
      {onRowClick: (row) => c.openDrawer(`Mission ${row.mission_id}`, [
        c.propertiesCard("Mission", row, ["mission_id", "program_id", "state", "target_reference", "source"]),
        c.el("div", {class: "bbh-section-head"},
          c.el("span", {class: "bbh-section-title", text: "Transition history"}),
          c.el("span", {class: "bbh-section-rule"})),
        c.timeline((row.execution_history || []).map((entry, index) => ({
          timestamp: null,
          title: entry,
          detail: index === 0 ? "first recorded transition" : `transition ${index + 1}`,
          tone: "info",
        }))),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · history is a record; replaying it produces no request"})),
      ])}));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("A mission marked executable is not an authorization", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "“Executable” records that the planning and approval chain completed. Execution still requires an admitted envelope for the exact target and capability, the frozen Phase 31 route and sixteen gates. The state column describes history, not permission."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"))))));
  },
};
