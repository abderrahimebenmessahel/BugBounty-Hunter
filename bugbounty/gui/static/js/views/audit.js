/** views/audit.js — the deterministic audit trail, exportable, printable. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Audit Center",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Audit Center",
      "Every recorded decision, transition and guard evaluation, in order, from the persisted audit stores. The trail is append-only and read-only here; exporting copies it without transforming it.",
      [
        c.button("Print", {variant: "ghost", onClick: () => window.print()}),
        c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true}),
      ]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let timeline, ledger;
    try {
      [timeline, ledger] = await Promise.all([
        get("/api/timeline"), get("/api/evidence/records"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const events = rows(timeline, "events");
    const records = rows(ledger, "records");
    holder.innerHTML = "";

    holder.append(c.toolbar(
      c.el("span", {class: "bbh-tiny bbh-muted",
        text: `${events.length} ledger event(s) · ${records.length} admitted evidence record(s)`}),
      c.select([{value: "", label: "All sources"}, {value: "live_event_ledger", label: "live_event_ledger"}, {value: "campaign_audit", label: "campaign_audit"}],
        "", {label: "Source", onChange: (value) => rerender(value)})));

    const listHost = document.createElement("div");
    holder.append(listHost);

    function rerender(filter = "") {
      listHost.innerHTML = "";
      const visible = filter ? events.filter((event) => event.source === filter) : events;
      if (!visible.length) {
        listHost.append(c.empty("No audit events",
          "No audit event is persisted. The ledger is written by campaigns and live validations; nothing here is generated for display."));
        return;
      }
      listHost.append(c.table(
        [
          {key: "when", label: "When", render: (row) => c.maybeDate(row.timestamp || (row.epoch ? new Date(row.epoch * 1000).toISOString() : null))},
          {key: "source", label: "Source", mono: true},
          {key: "actor", label: "Actor", mono: true},
          {key: "event_type", label: "Event"},
          {key: "digest", label: "Digest", mono: true, render: (row) => c.el("span", {class: "bbh-ellipsis", title: row.digest, text: row.digest})},
        ],
        visible.map((event) => ({
          ...event,
          timestamp: event.timestamp || (event.epoch ? new Date(event.epoch * 1000).toISOString() : null),
        })),
        {onRowClick: (row) => c.openDrawer(`Audit event ${row.digest}`, [
          c.propertiesCard("Event", row, ["source", "event_type", "actor", "epoch", "digest", "detail"]),
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge(row.source === "live_event_ledger" ? "TRUSTED_EVIDENCE" : "DETERMINISTIC")),
        ])}));
    }
    rerender();

    /* -- admitted evidence record trail -------------------------------- */
    holder.append(c.el("div", {style: "margin-top:24px"},
      c.section("Admitted evidence records", records.length
        ? c.table(
          [
            {key: "evidence_result_id", label: "Result id", mono: true, render: (row) => c.el("span", {class: "bbh-ellipsis", title: row.evidence_result_id, text: row.evidence_result_id})},
            {key: "asset_value", label: "Asset", mono: true},
            {key: "method", label: "Method", mono: true},
            {key: "provenance_classification", label: "Provenance", render: (row) => c.badge(row.provenance_classification)},
            {key: "approval_reference", label: "Approval reference", mono: true, render: (row) => c.el("span", {class: "bbh-ellipsis", title: row.approval_reference, text: row.approval_reference})},
          ],
          records,
          {onRowClick: (row) => c.openDrawer(`Evidence record ${row.evidence_fingerprint}`, [
            c.propertiesCard("Record", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE"),
              c.el("span", {text: " · an admitted record is retained evidence, not authorization for a new request"})),
          ])})
        : c.empty("No admitted evidence records", "No evidence record has passed admission. Retained evidence remains available but unadmitted."))));
  },
};
