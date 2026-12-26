/** views/requirements.js — open research requirements and their evidence contracts. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Research Requirements",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Research Requirements",
      "What the engine still needs to establish before a capability becomes available. Each requirement names its evidence contract and the next action — none of which this screen performs.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/requirements");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const groups = rows(payload, "groups");
    const all = groups.flatMap((group) => group.requirements || []);
    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Groups", groups.length, "requirement groups"),
      c.metric("Open", all.filter((req) => req.group === "OPEN").length, "not yet established", "warn"),
      c.metric("Established", all.filter((req) => req.group !== "OPEN").length, "closed by retained evidence", "ok"),
      c.metric("Distinct categories", new Set(all.map((req) => req.category)).size, "requirement categories")));

    if (!groups.length) {
      holder.append(c.empty("No requirements recorded",
        "The requirement store is empty. Requirements are derived from retained evidence and the vocabulary contract; nothing was generated to fill this screen."));
      return;
    }

    for (const group of groups) {
      holder.append(c.el("div", {style: "margin-top:16px"},
        c.section(`${group.name} (${(group.requirements || []).length})`,
          (group.requirements || []).length
            ? c.table(
              [
                {key: "category", label: "Category", mono: true},
                {key: "description", label: "Description"},
                {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "established" ? "ok" : "warn")},
                {key: "capability", label: "Capability", mono: true},
                {key: "next_action", label: "Next action"},
              ],
              group.requirements,
              {onRowClick: (row) => c.openDrawer(`Requirement ${row.category}`, [
                c.propertiesCard("Requirement", row, [
                  "requirement_id", "category", "group", "description", "status", "source",
                  "subject_id", "capability", "evidence_contract", "completion_criterion", "next_action",
                ]),
                c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
                  c.el("span", {text: " · a requirement is a research obligation, not a permission"})),
              ])})
            : c.empty(`No requirements in ${group.name}`, "This group is empty."))));
    }
  },
};
