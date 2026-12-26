/** views/summary-detail.js — one passive research summary and its semantic gaps. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Summary",

  async render(container, params, ctx) {
    const summaryId = params.summaryId;

    container.innerHTML = "";
    container.append(c.pageHead(`Passive summary ${c.truncate(summaryId, 32)}`,
      "A content-addressed passive research summary: entities, relationships, observations and the semantic gaps that remain open. The summary self-validates on read, without a pinned context.",
      [c.button("Back to evidence", {variant: "ghost", onClick: () => ctx.router.go("evidence")})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get(`/api/evidence/summaries/${summaryId}`);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";

    const counts = payload.counts || {};
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Observations", counts.observations ?? 0, "retained observations"),
      c.metric("Entities", counts.entities ?? 0, "distinct entities"),
      c.metric("Relationships", counts.relationships ?? 0, "observed relationships"),
      c.metric("Gaps", counts.gaps ?? payload.gaps ?? 0, "open semantic gaps", "warn")));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Operation binding", c.keyValue([
        ["operation_id", payload.binding?.operation_id || payload.context?.operation_binding?.operation_id || "—", {mono: true, break: true}],
        ["policy_version", payload.binding?.policy_version || payload.context?.operation_binding?.policy_version || "—", {mono: true}],
        ["expected_program_id", payload.binding?.expected_program_id || "—", {mono: true}],
        ["expected_scope_fingerprint", payload.binding?.expected_scope_fingerprint || "—", {mono: true, break: true}],
        ["expected_snapshot_id", payload.binding?.expected_snapshot_id || "—", {mono: true, break: true}],
        ["authorization_implied", payload.authorization_implied ? "yes" : "no — a summary implies nothing"],
      ]))));

    const gaps = rows(payload, "gaps");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Open semantic gaps", gaps.length
        ? c.table(
          [
            {key: "semantic_type", label: "Semantic type", mono: true},
            {key: "category", label: "Category", mono: true},
            {key: "description", label: "Why it is open"},
          ],
          gaps.map((gap) => typeof gap === "string"
            ? {semantic_type: gap, category: "—", description: "no retained observation establishes this semantic"}
            : {semantic_type: gap.semantic_type || gap.type, category: gap.category || "—", description: gap.description || gap.reason || "—"}),
          {onRowClick: (row) => c.openDrawer(`Gap: ${row.semantic_type}`, [
            c.propertiesCard("Gap", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: " · an open gap is a research requirement, not a defect"})),
          ])})
        : c.empty("No open gaps", "Every semantic the summary tracks is established by retained evidence."))));

    const entities = rows(payload, "entities");
    if (entities.length) {
      holder.append(c.el("div", {style: "margin-top:16px"},
        c.section("Entities", c.table(
          [{key: "value", label: "Value", mono: true}, {key: "kind", label: "Kind", mono: true}, {key: "occurrences", label: "Occurrences", numeric: true}],
          entities))));
    }

    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("Provenance", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "This summary was derived from retained evidence by a pure function. It carries no authorization, and its operation binding is a consistency check, not a permission grant."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE"),
          c.el("span", {text: ` · root ${payload.root || "—"}`}))))));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "Persisted record"}),
        c.el("span", {class: "bbh-section-rule"})),
      c.codeBlock(JSON.stringify(payload, null, 2))));
  },
};
