/**
 * views/targets.js — the target explorer.
 *
 * The explorer keeps the three target concepts apart (spec §22): IN_SCOPE,
 * EVIDENCE_SUPPORTED and AUTHORIZED are separate columns, never merged into
 * one “ready” flag, because a target that is in scope and has evidence is
 * still not authorized.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Target Explorer",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Target Explorer",
      "Concrete targets derived from persisted scope snapshots and observed links. The three columns below are deliberately independent: scope, evidence and authorization are different facts and are never collapsed into one readiness score.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/targets", {program_id: ctx.store.state.programId || null});
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const targets = rows(payload, "targets");
    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Targets", payload.count ?? targets.length, "derived from persisted records"),
      c.metric("In scope", targets.filter((row) => row.scope_status === "IN_SCOPE").length, "matched a scope snapshot"),
      c.metric("Evidence-supported", targets.filter((row) => row.evidence_status).length, "has retained evidence"),
      c.metric("Authorized", targets.filter((row) => row.authorization_status === "AUTHORIZED").length, "covered by an admitted envelope", "accent")));

    const programs = [...new Set(targets.map((row) => row.program_id))].sort();
    const filter = c.toolbar(
      c.el("label", {class: "bbh-tiny bbh-muted", text: "Program"}),
      c.select([{value: "", label: "All programs"}, ...programs.map((program) => ({value: program, label: program}))],
        ctx.store.state.programId || "", {label: "Program filter", onChange: (value) => {
          ctx.store.set({programId: value || null, programLabel: value || null});
          rerender(value);
        }}),
      c.el("label", {class: "bbh-tiny bbh-muted", text: "Scope"}),
      c.select([{value: "", label: "Any"}, {value: "IN_SCOPE", label: "IN_SCOPE"}, {value: "OUT_OF_SCOPE", label: "OUT_OF_SCOPE"}, {value: "UNKNOWN", label: "UNKNOWN"}],
        "", {label: "Scope filter", onChange: (value) => rerender(programSelect.value, value)}),
      c.el("span", {class: "bbh-tiny bbh-muted", id: "target-count"}));

    holder.append(filter);
    const programSelect = filter.querySelectorAll("select")[0];
    const listHost = document.createElement("div");
    holder.append(listHost);

    function rerender(programFilter = "", scopeFilter = "") {
      listHost.innerHTML = "";
      const visible = targets.filter((row) =>
        (!programFilter || row.program_id === programFilter) &&
        (!scopeFilter || row.scope_status === scopeFilter));
      document.getElementById("target-count").textContent = `${visible.length} shown`;
      if (!visible.length) {
        listHost.append(c.empty("No targets match",
          "No persisted target matches these filters. The explorer derives targets from scope snapshots and observed links; an empty result means neither store produced a match — no target was invented."));
        return;
      }
      listHost.append(c.table(
        [
          {key: "hostname", label: "Hostname", mono: true},
          {key: "program_name", label: "Program"},
          {key: "scope_status", label: "Scope", render: (row) => c.badge(row.scope_status, row.scope_status === "IN_SCOPE" ? "ok" : "warn")},
          {key: "match_kind", label: "Scope match", mono: true},
          {key: "scope_source_value", label: "Scope source", mono: true},
          {key: "evidence_status", label: "Evidence", render: (row) => row.evidence_status ? c.badge(row.evidence_status, "info") : c.badge("NONE", "neutral")},
          {key: "authorization_status", label: "Authorization", render: (row) => c.badge(row.authorization_status, row.authorization_status === "AUTHORIZED" ? "ok" : "danger")},
        ],
        visible,
        {onRowClick: (row) => ctx.router.go("target-detail", {targetKey: row.target_url})}));
    }
    rerender(ctx.store.state.programId || "");
  },
};
