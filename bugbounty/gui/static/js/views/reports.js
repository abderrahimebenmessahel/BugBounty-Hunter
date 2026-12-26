/** views/reports.js — persisted report files and their rotation family. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

const KIND_TONE = {
  "rotation-queue": "info",
  "consolidated": "warn",
  "program-report": "neutral",
};

export default {
  title: "Reports",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Reports",
      "Every persisted markdown report under reports/, with the rotation family each file belongs to. A rotation file (program-queue, consolidated-negative) covers the queue as a whole and is never attributed to one program.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/reports");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const items = rows(payload, "items");
    holder.innerHTML = "";

    if (!items.length) {
      holder.append(c.empty("No reports available",
        "The reports directory holds no markdown file, or this GUI process is pointed at a data tree that has none. No report was invented to fill this screen."));
      return;
    }

    const kinds = payload.kinds || {};
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Reports", payload.count ?? items.length, "markdown files on disk"),
      c.metric("Rotation queue", kinds["rotation-queue"] ?? 0, "program-queue-* rotation files"),
      c.metric("Consolidated", kinds["consolidated"] ?? 0, "consolidated-negative-* files"),
      c.metric("Program reports", kinds["program-report"] ?? 0, "program-scoped reports")));

    const totalBytes = items.reduce((sum, row) => sum + (row.size_bytes || 0), 0);
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "2", style: "margin-top:12px"},
      c.metric("Total size", formatBytes(totalBytes), "sum of report file sizes"),
      c.metric("Directory", payload.reports_dir || "—", "resolved by the backend")));

    holder.append(c.table(
      [
        {key: "name", label: "File", mono: true, render: (row) =>
          c.el("span", {class: "bbh-ellipsis", title: row.name, text: row.name})},
        {key: "kind", label: "Family", render: (row) => c.badge(row.kind, KIND_TONE[row.kind] || "neutral")},
        {key: "program", label: "Program", mono: true, render: (row) =>
          row.program ? row.program : c.el("span", {class: "bbh-muted", text: "— queue-wide —"})},
        {key: "date", label: "Date", mono: true},
        {key: "size_bytes", label: "Size", numeric: true, render: (row) => formatBytes(row.size_bytes || 0)},
      ],
      items,
      {onRowClick: (row) => this.openReport(row)}));

    if (payload.note) {
      holder.append(c.el("div", {class: "bbh-card", style: "margin-top:16px"},
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
            c.el("span", {text: ` · ${payload.note}`})))));
    }
  },

  async openReport(row) {
    c.openDrawer(`Report ${row.name}`, [
      c.skeleton(8),
    ]);
    let payload;
    try {
      payload = await get(`/api/reports/${encodeURIComponent(row.name)}`);
    } catch (err) {
      c.closeDrawer();
      c.toast(err.short || "The report could not be read", "danger", 6000);
      return;
    }
    const lines = payload.preview_lines || [];
    // Plain text only: report content is never interpreted as markup.
    const preview = c.el("pre", {class: "bbh-code"}, lines.join("\n"));
    c.openDrawer(`Report ${payload.name || row.name}`, [
      c.propertiesCard("Report", {
        name: payload.name,
        family: payload.kind,
        program: payload.program || "queue-wide",
        date: payload.date,
        size_bytes: payload.size_bytes,
        line_count: payload.line_count,
        preview_truncated: payload.truncated ? "yes — first 50 lines" : "no",
      }, ["name", "family", "program", "date", "size_bytes", "line_count", "preview_truncated"]),
      c.el("div", {class: "bbh-card"},
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-section-head"},
            c.el("span", {class: "bbh-section-title", text: "Preview"}),
            c.el("span", {class: "bbh-section-rule"})),
          preview)),
      c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
        c.el("span", {text: ` · ${payload.note || "read-only preview"}`})),
    ]);
  },
};

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit === 0 ? value : value.toFixed(1)} ${units[unit]}`;
}
