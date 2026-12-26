/** views/snapshots.js — persisted scope snapshots. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Snapshots",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Scope Snapshots",
      "Content-addressed scope snapshots. A snapshot is the authoritative in-scope asset list for one program at one moment; scope matching is done against a snapshot's fingerprint, never against a live fetch.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/snapshots");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const snapshots = rows(payload, "snapshots");
    holder.innerHTML = "";

    if (!snapshots.length) {
      holder.append(c.empty("No snapshots persisted",
        "No scope snapshot exists under data/campaign/snapshots. Snapshots are written by ingestion; none was invented here."));
      return;
    }

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Snapshots", snapshots.length, "persisted scope snapshots"),
      c.metric("Programs", new Set(snapshots.map((row) => row.program_id)).size, "distinct programs"),
      c.metric("Platforms", new Set(snapshots.map((row) => row.platform)).size, "ingestion platforms"),
      c.metric("Origins", new Set(snapshots.map((row) => row.origin?.kind)).size, "origin kinds")));

    holder.append(c.table(
      [
        {key: "snapshot_id", label: "Snapshot id", mono: true, render: (row) =>
          c.el("span", {class: "bbh-ellipsis", title: row.snapshot_id, text: row.snapshot_id})},
        {key: "program_id", label: "Program", mono: true},
        {key: "platform", label: "Platform", mono: true},
        {key: "in_scope_count", label: "In scope", numeric: true},
        {key: "origin_kind", label: "Origin", mono: true, render: (row) => String(row.origin?.kind || "—")},
        {key: "origin_record", label: "Origin record", mono: true, render: (row) =>
          c.el("span", {class: "bbh-ellipsis", title: String(row.origin?.record_id || ""), text: String(row.origin?.record_id || "—")})},
      ],
      snapshots,
      {onRowClick: (row) => c.openDrawer(`Snapshot ${row.snapshot_id.slice(0, 16)}…`, [
        c.propertiesCard("Snapshot", row, ["snapshot_id", "program_id", "platform", "scope_fingerprint", "in_scope_count", "source"]),
        c.propertiesCard("Origin", row.origin),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · a snapshot is scope; scope is not authorization"})),
      ])}));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("How scope matching works", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "A target is matched against a persisted snapshot by the existing scope validator, once. This screen never re-interprets scope, never widens a match and never treats a near-miss hostname as in scope. Wildcard entries are matched by the validator's own rules, and a failure to match fails closed."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"))))));
  },
};
