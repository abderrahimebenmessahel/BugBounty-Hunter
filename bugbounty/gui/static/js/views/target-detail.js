/**
 * views/target-detail.js — one target's three concepts, side by side.
 *
 * Searches the target explorer result set for the requested URL and renders
 * every fact that could be derived about it.  Where a fact is absent, the
 * screen says UNAVAILABLE rather than inferring it — the same rule the
 * dashboard enforces server-side.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Target",

  async render(container, params, ctx) {
    const targetUrl = decodeURIComponent(params.targetKey || "");

    container.innerHTML = "";
    container.append(c.pageHead(`Target ${c.truncate(targetUrl, 48)}`,
      "The three concepts below are computed independently. A target can be in scope and have evidence and still not be authorized — that gap is the work, not a UI bug.",
      [c.button("Back to explorer", {variant: "ghost", onClick: () => ctx.router.go("targets")})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/targets");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const targets = rows(payload, "targets");
    const target = targets.find((row) => row.target_url === targetUrl) || null;
    holder.innerHTML = "";

    if (!target) {
      holder.append(c.empty("Target not in the derived set",
        `“${targetUrl}” is not among the targets derived from persisted scope snapshots and observed links. It may exist in a store the explorer does not read, or the URL may be malformed. Nothing was inferred in its place.`,
        {strict: false}));
      return;
    }

    /* -- the three concepts -------------------------------------------- */
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "3"},
      conceptCard("IN_SCOPE", target.scope_status === "IN_SCOPE" ? "IN_SCOPE" : (target.scope_status || "UNKNOWN"),
        target.scope_status === "IN_SCOPE",
        `Matched scope source: ${target.scope_source_value || "—"} (match kind ${target.match_kind || "—"}). Scope says the asset may be researched. It grants no request.`),
      conceptCard("EVIDENCE_SUPPORTED", target.evidence_status || "NONE", Boolean(target.evidence_status),
        `Retained evidence ${target.evidence_status ? "exists for this target" : "does not exist for this target"}. Evidence describes what was observed; it never authorizes a new request.`),
      conceptCard("AUTHORIZED", target.authorization_status || "UNKNOWN", target.authorization_status === "AUTHORIZED",
        target.authorization_status === "AUTHORIZED"
          ? "An admitted envelope covers this target for a named capability and budget."
          : "No admitted envelope covers this target. No target-facing action is possible until one is received.")));

    /* -- facts --------------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Derived facts", c.keyValue([
        ["target_url", target.target_url, {mono: true, break: true}],
        ["hostname", target.hostname, {mono: true}],
        ["program_id", target.program_id, {mono: true}],
        ["program_name", target.program_name],
        ["match_kind", target.match_kind || "—", {mono: true}],
        ["scope_source_value", target.scope_source_value || "—", {mono: true, break: true}],
        ["scope_fingerprint", target.scope_fingerprint || "—", {mono: true, break: true}],
        ["selection_status", target.selection_status || "not selected"],
        ["evidence_status", target.evidence_status || "none"],
        ["authorization_status", target.authorization_status || "UNKNOWN"],
      ]))));

    /* -- evidence link sets mentioning this hostname -------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Retained evidence mentioning this host", linkSetsCard(target.hostname))));

    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("What would be needed to act on this target", c.el("ul", {class: "bbh-small"},
        ...[
          "An approved research task naming this target (HUMAN DECISION, recorded out of band).",
          "An admitted authorization envelope pinning this asset, the capability and the budget (AUTHORIZED INPUT, received not issued).",
          "Every one of the sixteen execution gates to pass, including the frozen Phase 31 route.",
          "A request budget greater than zero. This interface cannot increase one.",
        ].map((line) => c.el("li", {text: line})),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · the GUI holds none of these; it only displays their state"}))))));
  },
};

function conceptCard(name, value, positive, text) {
  return c.card(name, [
    c.el("div", {style: "margin-bottom:8px"}, c.badge(value, positive ? "ok" : (value === "UNKNOWN" || value === "NONE" ? "neutral" : "warn"))),
    c.el("div", {class: "bbh-small bbh-muted", text}),
    c.el("div", {class: "bbh-prov"}, c.provenanceBadge(name === "AUTHORIZED" ? "AUTHORIZED" : (name === "EVIDENCE_SUPPORTED" ? "TRUSTED_EVIDENCE" : "DETERMINISTIC"))),
  ]);
}

async function linkSetsCard(hostname) {
  try {
    const payload = await get("/api/evidence/link-sets");
    const sets = rows(payload, "link_sets");
    if (!sets.length) {
      return c.empty("No link sets retained", "No observed-link set is persisted, so no evidence mentions this host.");
    }
    return c.table(
      [
        {key: "program_id", label: "Program", mono: true},
        {key: "root", label: "Root", mono: true},
        {key: "observations", label: "Observations", numeric: true},
        {key: "mission_id", label: "Mission", mono: true},
      ],
      sets,
      {onRowClick: (row) => c.openDrawer(`Link set ${row.source_result_digest.slice(0, 16)}…`, [
        c.propertiesCard("Link set", row),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE"),
          c.el("span", {text: " · retained passive observation; not an authorization"})),
      ])});
  } catch (err) {
    return c.errorPanel(err);
  }
}
