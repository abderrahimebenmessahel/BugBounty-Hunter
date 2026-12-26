/** views/semantics.js — the semantic surface: vocabulary contract and artifacts. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Semantic Surface",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Semantic Surface",
      "The evidence-bound vocabulary the engine is allowed to derive, plus the artifacts derived so far. A semantic type not in this vocabulary cannot be produced, and no inference source listed below may be used to invent one.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let vocab, artifacts;
    try {
      [vocab, artifacts] = await Promise.all([
        get("/api/semantics/vocabulary"), get("/api/semantics/artifacts"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const types = rows(vocab.vocabulary, "vocabulary") || rows(vocab, "vocabulary");
    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Semantic types", types.length, "types in the bound vocabulary"),
      c.metric("Forbidden sources", (vocab.forbidden_inference_sources || []).length, "sources that may never invent a semantic", "warn"),
      c.metric("Artifacts", artifacts.count ?? (artifacts.artifacts || []).length, "artifacts derived from admitted records"),
      c.metric("Policy version", vocab.policy_version || "—", "vocabulary contract pinning", "accent")));

    /* -- forbidden inference sources ----------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Forbidden inference sources", [
        c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
          text: "A semantic type may never be derived from any of these. They are listed in the vocabulary contract itself; the GUI duplicates no rule and enforces nothing — it shows the contract the backend already enforces."}),
        c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap"},
          ...(vocab.forbidden_inference_sources || []).map((source) =>
            c.badge(source, "danger"))),
      ])));

    /* -- vocabulary table ---------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Bound vocabulary", types.length
        ? c.table(
          [
            {key: "semantic_type", label: "Semantic type", mono: true},
            {key: "required_by", label: "Required by", render: (row) =>
              (row.required_by || []).map((item) => c.badge(item, "info"))},
            {key: "established_by", label: "Established by", render: (row) =>
              (row.established_by || []).map((item) => c.badge(item, "ok"))},
            {key: "description", label: "Description"},
          ],
          types,
          {onRowClick: (row) => c.openDrawer(`Semantic type: ${row.semantic_type}`, [
            c.propertiesCard("Vocabulary entry", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: ` · policy ${vocab.policy_version}`})),
          ])})
        : c.empty("Vocabulary is empty", "The persisted vocabulary contract declares no semantic type."))));

    /* -- artifacts ----------------------------------------------------- */
    const artifactRows = rows(artifacts, "artifacts");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Derived semantic artifacts", artifactRows.length
        ? c.table(
          [
            {key: "record_id", label: "Record id", mono: true},
            {key: "target_url", label: "Target", mono: true},
            {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "ADMITTED" ? "ok" : "warn")},
            {key: "derived_by", label: "Derived by", mono: true},
            {key: "reason", label: "Reason"},
          ],
          artifactRows,
          {onRowClick: (row) => c.openDrawer(`Artifact ${row.record_id}`, [
            c.propertiesCard("Artifact", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: " · an artifact is derived from an admitted record; it is not authorization"})),
          ])})
        : c.empty("No artifacts derived", "No semantic artifact has been derived from an admitted record yet."))));

    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("Contract versions", c.keyValue([
        ["schema_version", vocab.schema_version, {mono: true, break: true}],
        ["policy_version", vocab.policy_version, {mono: true}],
        ["derivation_rule_version", vocab.derivation_rule_version, {mono: true}],
      ]))));
  },
};
