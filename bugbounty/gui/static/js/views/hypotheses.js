/** views/hypotheses.js — vulnerability hypotheses and their confidence. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Hypotheses",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Hypotheses",
      "AI-proposed vulnerability hypotheses with their confidence, supporting evidence and verification state. Every one is labelled NON-AUTHORITATIVE: a hypothesis is a lead to check, never a finding and never an authorization.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/hypotheses");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const hypotheses = rows(payload, "hypotheses");
    holder.innerHTML = "";

    if (!hypotheses.length) {
      holder.append(c.empty("No hypotheses recorded",
        "No vulnerability hypothesis is persisted. Hypotheses are produced by the analysis stage from candidates; none exists in the current stores, and none was invented here."));
      return;
    }

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Hypotheses", payload.count ?? hypotheses.length, "persisted hypotheses"),
      c.metric("Requires verification", hypotheses.filter((row) => row.requires_verification).length, "cannot be reported without evidence", "warn"),
      c.metric("High priority", hypotheses.filter((row) => row.priority === "high").length, "ranked high by the deterministic scorer", "accent"),
      c.metric("Mean confidence", hypotheses.length
        ? (hypotheses.reduce((sum, row) => sum + (row.confidence || 0), 0) / hypotheses.length).toFixed(2)
        : "—", "0.0 – 1.0, from the confidence scorer")));

    holder.append(c.table(
      [
        {key: "title", label: "Hypothesis"},
        {key: "category", label: "Category", mono: true},
        {key: "priority", label: "Priority", render: (row) => c.badge(row.priority, row.priority === "high" ? "danger" : (row.priority === "medium" ? "warn" : "neutral"))},
        {key: "confidence", label: "Confidence", numeric: true, render: (row) => String(row.confidence ?? "—")},
        {key: "requires_verification", label: "Verification", render: (row) =>
          c.badge(row.requires_verification ? "REQUIRED" : "not required", row.requires_verification ? "warn" : "ok")},
        {key: "program_id", label: "Program", mono: true},
      ],
      hypotheses,
      {onRowClick: (row) => c.openDrawer(row.title, [
        c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px"},
          c.provenanceBadge("AI-PROPOSED"),
          c.badge(row.priority, row.priority === "high" ? "danger" : "warn"),
          c.badge(`confidence ${row.confidence}`, "info")),
        c.propertiesCard("Hypothesis", row, [
          "hypothesis_id", "program_id", "category", "title", "description", "confidence",
          "priority", "requires_verification", "workflow_id",
        ]),
        c.el("div", {class: "bbh-section-head"},
          c.el("span", {class: "bbh-section-title", text: "Supporting evidence"}),
          c.el("span", {class: "bbh-section-rule"})),
        c.el("ul", {class: "bbh-small"}, ...(row.supporting_evidence || []).map((item) => c.el("li", {text: item}))),
        c.el("div", {class: "bbh-section-head", style: "margin-top:12px"},
          c.el("span", {class: "bbh-section-title", text: "Rationale"}),
          c.el("span", {class: "bbh-section-rule"})),
        c.el("div", {class: "bbh-small"}, c.el("p", {text: row.rationale || "—"})),
        row.provenance_notes ? c.el("div", {class: "bbh-code", style: "margin-top:10px", text: row.provenance_notes}) : null,
        c.el("div", {class: "bbh-prov"}, c.el("span",
          {text: "NON-AUTHORITATIVE — an AI hypothesis is never a finding, never a scope statement and never an authorization."})),
      ])}));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("How confidence is computed", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "Confidence comes from the deterministic confidence scorer: it combines source quality, cross-source agreement and deduplication, and it never counts a duplicate observation twice. A confidence number is a triage signal, not evidence of a vulnerability."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("AI-DERIVED"))))));
  },
};
