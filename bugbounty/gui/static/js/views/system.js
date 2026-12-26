/** views/system.js — system status: versions, integrity, guards, counts. */

import {get} from "../api.js";
import * as c from "../components.js";

export default {
  title: "System Status",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("System Status",
      "Versions, persisted record counts, integrity checks and guard counters. Every number below is computed by the backend on request; none is cached in the browser.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let status, actions;
    try {
      [status, actions] = await Promise.all([
        get("/api/system/status"), get("/api/actions"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";

    const phase = status.phase31_frozen || {};
    const integrity = status.memory_integrity || {};

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("GUI version", status.gui_version, "bugbounty.gui package", "accent"),
      c.metric("Config version", status.config_version, "settings schema in force"),
      c.metric("Python", status.python_version, "interpreter"),
      c.metric("Schema", status.schema_version, "API envelope schema", "accent")));

    /* -- record counts ------------------------------------------------- */
    const counts = status.counts || {};
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Persisted record counts", c.table(
        [
          {key: "store", label: "Store"},
          {key: "count", label: "Records", numeric: true},
        ],
        Object.entries(counts).map(([store, count]) => ({
          store: store.replace(/_/g, " "), count,
        }))))));

    /* -- integrity ----------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Integrity", c.keyValue([
        ["phase31_frozen", phase.status || "—"],
        ["phase31_artifacts_pinned", String(phase.artifacts_pinned ?? 0)],
        ["phase31_failures", String((phase.failures || []).length)],
        ["memory_integrity", integrity.status || "—"],
        ["memory_errors", String((integrity.counts || {}).ERROR ?? 0)],
        ["memory_warnings", String((integrity.counts || {}).WARNING ?? 0)],
        ["memory_info", String((integrity.counts || {}).INFO ?? 0)],
      ]))));

    if ((phase.failures || []).length) {
      holder.append(c.el("div", {class: "bbh-error-panel", style: "margin-top:10px"},
        c.el("h4", {text: "Phase 31 manifest failures"}),
        c.el("ul", {class: "bbh-small"}, ...phase.failures.map((failure) => c.el("li", {text: failure})))));
    }

    /* -- contract checks ---------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Contract checks", c.table(
        [
          {key: "check", label: "Check"},
          {key: "value", label: "Violations", numeric: true},
          {key: "status", label: "Status", render: (row) =>
            c.badge(row.value === 0 ? "PASS" : "FAIL", row.value === 0 ? "ok" : "danger")},
        ],
        Object.entries(status.contract_checks || {}).map(([check, value]) => ({
          check: check.replace(/_violations$/, "").replace(/_/g, " "), value,
        }))))));

    /* -- guards -------------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Guards", c.table(
        [
          {key: "guard", label: "Guard"},
          {key: "value", label: "Count", numeric: true},
          {key: "status", label: "Status", render: (row) =>
            c.badge(row.value === 0 ? "CLEAN" : "VIOLATION", row.value === 0 ? "ok" : "danger")},
        ],
        Object.entries(status.guards || {}).map(([guard, value]) => ({
          guard: guard.replace(/_/g, " "), value,
        }))))));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Action surface", [
        c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
          text: `${(actions.actions || []).length} action(s) across ${(actions.classifications || []).length} classification(s). The action model is fetched from the backend — the frontend offers no action it does not declare.`}),
        c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap"},
          ...(actions.classifications || []).map((classification) =>
            c.badge(classification, classification.includes("TARGET") ? "danger" : "info"))),
      ])));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Data directory", [
        c.el("div", {class: "bbh-mono bbh-small bbh-break", text: status.data_dir}),
        c.el("div", {class: "bbh-tiny bbh-muted", style: "margin-top:6px",
          text: "All records shown by this console live under this directory. The console reads them through the API; it never opens a file directly."}),
      ])));
  },
};
