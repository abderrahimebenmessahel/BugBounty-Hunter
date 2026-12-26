/** views/evidence.js — evidence explorer: link sets, summaries, records. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Evidence Explorer",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Evidence Explorer",
      "Retained passive evidence: observed-link sets, semantic summaries and admitted records. Every item is content-addressed by digest; every item is evidence, never authorization.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let linkSets, summaries, records;
    try {
      [linkSets, summaries, records] = await Promise.all([
        get("/api/evidence/link-sets"), get("/api/evidence/summaries"), get("/api/evidence/records"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const sets = rows(linkSets, "link_sets");
    const sums = rows(summaries, "summaries");
    const recs = rows(records, "records");
    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Link sets", linkSets.count ?? sets.length, "observed-link sets, content-addressed"),
      c.metric("Summaries", summaries.count ?? sums.length, "passive research summaries"),
      c.metric("Admitted records", records.count ?? recs.length, "records that passed admission", "accent"),
      c.metric("Truncated sets", sets.filter((set) => set.truncated).length, "bounded previews, not full bodies")));

    /* -- link sets ----------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Observed-link sets", sets.length
        ? c.table(
          [
            {key: "source_result_digest", label: "Digest", mono: true, render: (row) => c.link(c.truncate(row.source_result_digest, 20), "link-set-detail", {digest: row.source_result_digest})},
            {key: "program_id", label: "Program", mono: true},
            {key: "root", label: "Root", mono: true},
            {key: "observations", label: "Observations", numeric: true},
            {key: "observed_urls", label: "URLs", numeric: true},
            {key: "truncated", label: "Truncated", render: (row) => c.badge(row.truncated ? "yes" : "no", row.truncated ? "warn" : "neutral")},
          ],
          sets)
        : c.empty("No link sets", "No observed-link set is persisted. A link set is written when a controlled GET retains its observed links."))));

    /* -- summaries ----------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Passive research summaries", sums.length
        ? c.table(
          [
            {key: "summary_id", label: "Digest", mono: true, render: (row) => c.link(c.truncate(row.summary_id, 20), "summary-detail", {summaryId: row.summary_id})},
            {key: "root", label: "Root", mono: true},
            {key: "program_id", label: "Program", mono: true},
            {key: "observations", label: "Observations", numeric: true, render: (row) => String(row.counts?.observations ?? "—")},
            {key: "entities", label: "Entities", numeric: true, render: (row) => String(row.counts?.entities ?? "—")},
            {key: "relationships", label: "Relationships", numeric: true, render: (row) => String(row.counts?.relationships ?? "—")},
            {key: "gaps", label: "Gaps", numeric: true, render: (row) => String(row.gaps ?? row.counts?.gaps ?? "—")},
          ],
          sums)
        : c.empty("No summaries", "No passive research summary is persisted. Summaries are derived from retained evidence by a pure function."))));

    /* -- admitted records ---------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Admitted evidence records", recs.length
        ? c.table(
          [
            {key: "evidence_result_id", label: "Result id", mono: true, render: (row) => c.el("span", {class: "bbh-ellipsis", title: row.evidence_result_id, text: row.evidence_result_id})},
            {key: "asset_value", label: "Asset", mono: true},
            {key: "method", label: "Method", mono: true},
            {key: "program_id", label: "Program", mono: true},
            {key: "provenance_classification", label: "Provenance", render: (row) => c.badge(row.provenance_classification)},
          ],
          recs,
          {onRowClick: (row) => c.openDrawer(`Evidence record ${row.evidence_fingerprint}`, [
            c.propertiesCard("Record", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE")),
          ])})
        : c.empty("No admitted records", "No evidence record has passed admission. Unadmitted retained evidence is still visible in the link sets above."))));

    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("Evidence is not authorization", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "Every digest above is retained observation. Acquiring new evidence always requires its own approved task and admitted envelope; a historical record never becomes permission for a future request."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE"))))));
  },
};
