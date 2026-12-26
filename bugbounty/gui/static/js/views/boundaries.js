/** views/boundaries.js — the security boundary reference. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  Title: "Boundaries",
  title: "Security Boundaries",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Security Boundaries",
      "The enforced layering and the forbidden routes. This is the contract the whole console is built against: the GUI renders, the API presents, the manager delegates, and authority never moves downward.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let status, boundaries;
    try {
      [status, boundaries] = await Promise.all([
        get("/api/system/status"), get("/api/boundaries"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";

    /* -- layering ------------------------------------------------------ */
    holder.append(c.section("Enforced layering", c.table(
      [
        {key: "layer", label: "Layer"},
        {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "ACTIVE" ? "ok" : "warn")},
        {key: "rule", label: "Rule in force"},
      ],
      rows(boundaries, "layers"),
      {onRowClick: (row) => c.openDrawer(`Layer: ${row.layer}`, [
        c.propertiesCard("Layer", row),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")),
      ])})));

    /* -- forbidden routes ---------------------------------------------- */
    const forbidden = rows(boundaries, "forbidden");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Forbidden routes", forbidden.length
        ? c.table(
          [
            {key: "route", label: "Forbidden route", mono: true},
            {key: "why", label: "Why it is forbidden"},
          ],
          forbidden.map((row) => ({
            route: row.route || row.path,
            why: row.why || row.reason || row.rule || "—",
          })),
          {onRowClick: (row) => c.openDrawer(`Forbidden: ${row.route}`, [
            c.propertiesCard("Forbidden route", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: " · enforced structurally, not by convention"})),
          ])})
        : c.empty("No forbidden routes declared", "The boundary contract lists no forbidden route."))));

    /* -- live guard counters ------------------------------------------- */
    const guards = status.guards || {};
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Live guard counters (this session)", c.table(
        [
          {key: "guard", label: "Guard"},
          {key: "value", label: "Count", numeric: true},
          {key: "status", label: "Status", render: (row) =>
            c.badge(row.value === 0 ? "CLEAN" : "VIOLATION", row.value === 0 ? "ok" : "danger")},
        ],
        Object.entries(guards).map(([guard, value]) => ({
          guard: guard.replace(/_/g, " "), value,
        }))))));

    /* -- what the GUI cannot do, from the action model ----------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Structural guarantees", c.el("ul", {class: "bbh-small"},
        ...[
          "The GUI package imports no network client and no subprocess; the only socket is the loopback listener in server.py.",
          "The route table is exhaustive: a path not in it returns 404 ROUTE_NOT_IN_TABLE, not a guess.",
          "The execute action is issued with no Phase31 runner, so the runner gate fails closed and no request is emitted.",
          "The envelope path calls from_dict only — receive, never construct, widen or re-issue.",
          "No scope, budget, capability, semantic, provenance, approval or Phase31 validation exists in the frontend; each is delegated.",
        ].map((line) => c.el("li", {text: line})),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · machine-checked by forbidden_imports() on every boot"}))))));
  },
};
