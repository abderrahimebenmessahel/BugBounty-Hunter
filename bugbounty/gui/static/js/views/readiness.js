/** views/readiness.js — global readiness: gates, frozen route, integrity. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Readiness",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Readiness Panel",
      "Whether the system is ready for a controlled live mission: frozen Phase 31 route, memory integrity, contract validators and guard counters. Each check below is computed by the backend; this panel reports the result and never relaxes a threshold.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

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

    const phase = status.phase31_frozen || {};
    const integrity = status.memory_integrity || {};
    const contracts = status.contract_checks || {};
    const guards = status.guards || {};

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Phase 31 route", phase.status || "—", `${phase.artifacts_pinned ?? 0} artifact(s) pinned by manifest`,
        phase.status === "FROZEN" ? "ok" : "danger"),
      c.metric("Memory integrity", integrity.status || "—",
        `${(integrity.counts || {}).ERROR ?? 0} error(s), ${(integrity.counts || {}).WARNING ?? 0} warning(s)`,
        integrity.status === "VERIFIED" ? "ok" : "warn"),
      c.metric("Contract violations", sumValues(contracts), "across four validators", sumValues(contracts) === 0 ? "ok" : "danger"),
      c.metric("Guard violations", sumValues(guards), "static + runtime guards", sumValues(guards) === 0 ? "ok" : "danger")));

    /* -- phase 31 detail ----------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Phase 31 controlled-execution route", [
        c.el("div", {style: "margin-bottom:10px"},
          c.badge(phase.status || "UNKNOWN", phase.status === "FROZEN" ? "frozen" : "danger")),
        c.el("div", {class: "bbh-small bbh-muted",
          text: "The controlled execution route is pinned by a sha256 manifest. The GUI does not construct a Phase31 runner and cannot substitute one; execution requests without the frozen route fail closed at the runner gate."}),
        (phase.failures || []).length
          ? c.el("div", {class: "bbh-error-panel", style: "margin-top:10px"},
              c.el("h4", {text: "Manifest failures"}),
              c.el("ul", {class: "bbh-small"}, ...phase.failures.map((failure) => c.el("li", {text: failure}))))
          : c.el("div", {class: "bbh-prov", style: "margin-top:10px"}, c.provenanceBadge("FROZEN"),
              c.el("span", {text: ` · ${phase.artifacts_pinned ?? 0} artifact(s) pinned, zero failures`})),
      ])));

    /* -- contract validators ------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Contract validators", c.table(
        [
          {key: "validator", label: "Validator"},
          {key: "violations", label: "Violations", numeric: true},
          {key: "status", label: "Status", render: (row) =>
            c.badge(row.violations === 0 ? "PASS" : "FAIL", row.violations === 0 ? "ok" : "danger")},
        ],
        Object.entries(contracts).map(([validator, violations]) => ({
          validator: validator.replace(/_violations$/, "").replace(/_/g, " "),
          violations,
        }))))));

    /* -- guards -------------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Guard counters", c.table(
        [
          {key: "guard", label: "Guard"},
          {key: "value", label: "Count", numeric: true},
          {key: "status", label: "Status", render: (row) =>
            c.badge(row.value === 0 ? "CLEAN" : "VIOLATION", row.value === 0 ? "ok" : "danger")},
        ],
        Object.entries(guards).map(([guard, value]) => ({
          guard: guard.replace(/_/g, " "),
          value,
        }))))));

    /* -- boundary layers ----------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Boundary layers", c.table(
        [
          {key: "layer", label: "Layer"},
          {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "ACTIVE" ? "ok" : "warn")},
          {key: "rule", label: "Rule"},
        ],
        rows(boundaries, "layers")))));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Version provenance", c.keyValue([
        ["gui_version", status.gui_version, {mono: true}],
        ["config_version", status.config_version, {mono: true}],
        ["schema_version", status.schema_version, {mono: true, break: true}],
        ["python_version", status.python_version, {mono: true}],
        ["data_dir", status.data_dir, {mono: true, break: true}],
      ]))));
  },
};

function sumValues(object) {
  return Object.values(object || {}).reduce((sum, value) => sum + (typeof value === "number" ? value : 0), 0);
}
