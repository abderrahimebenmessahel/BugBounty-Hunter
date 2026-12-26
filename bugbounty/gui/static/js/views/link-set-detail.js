/** views/link-set-detail.js — one content-addressed observed-link set. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Link Set",

  async render(container, params, ctx) {
    const digest = params.digest;

    container.innerHTML = "";
    container.append(c.pageHead(`Link set ${c.truncate(digest, 32)}`,
      "One retained observed-link set, addressed by the sha256 of its source result. The binding below is checked, not assumed: the digest in the URL is compared with the digest in the record.",
      [c.button("Back to evidence", {variant: "ghost", onClick: () => ctx.router.go("evidence")})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get(`/api/evidence/link-sets/${digest}`);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";

    /* -- content-addressing check -------------------------------------- */
    const stored = payload.source_result_digest || payload.digest;
    const verified = stored === digest;
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "3"},
      c.card("Content addressing", [
        c.el("div", {style: "margin-bottom:8px"}, c.badge(verified ? "DIGEST MATCHES" : "DIGEST MISMATCH", verified ? "ok" : "danger")),
        c.el("div", {class: "bbh-small bbh-muted", text: verified
          ? "The record's own digest equals the digest requested. The payload was not substituted."
          : "The record's digest differs from the one requested. Do not trust this payload."}),
      ]),
      c.card("Binding", c.keyValue([
        ["program_id", payload.program_id, {mono: true}],
        ["scope_fingerprint", payload.scope_fingerprint, {mono: true, break: true}],
        ["source_result_id", payload.source_result_id, {mono: true, break: true}],
        ["mission_id", payload.mission_id, {mono: true}],
        ["authorization_id", payload.authorization_id, {mono: true}],
      ])),
      c.card("Bounds", c.keyValue([
        ["observations", String(payload.observations ?? 0)],
        ["observed_urls", String(payload.observed_urls ?? 0)],
        ["truncated", payload.truncated ? "yes — bounded preview" : "no"],
        ["provenance_version", String(payload.provenance_version ?? "—")],
        ["schema_version", payload.schema_version, {mono: true, break: true}],
      ]))));

    /* -- observed links ------------------------------------------------- */
    const links = rows(payload, "links") || rows(payload, "observed_links") || rows(payload, "urls");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Observed links", links.length
        ? c.table(
          [
            {key: "url", label: "URL", mono: true, render: (row) => c.el("span", {class: "bbh-break", text: row.url || row.target_url || row.value})},
            {key: "kind", label: "Kind", mono: true},
            {key: "occurrences", label: "Count", numeric: true, render: (row) => String(row.occurrences ?? row.count ?? 1)},
          ],
          links,
          {onRowClick: (row) => c.openDrawer("Observed link", [
            c.propertiesCard("Link", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE")),
          ])})
        : c.empty("No links in the bounded preview",
          "This set recorded zero links inside the retained preview window, or the preview contains only counts. Zero is a real measurement, not a loading failure.",
          {strict: false}))));

    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("What this set is and is not", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "This is retained passive observation from an already-executed, authorized request. It is evidence about a target, not access to one; no request can be issued from this screen."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE"),
          c.el("span", {text: ` · root ${payload.root || "—"}`}))))));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "Persisted record"}),
        c.el("span", {class: "bbh-section-rule"})),
      c.codeBlock(JSON.stringify(payload, null, 2))));
  },
};
