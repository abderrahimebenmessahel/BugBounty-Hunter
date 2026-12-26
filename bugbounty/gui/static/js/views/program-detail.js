/** views/program-detail.js — one program and its full scope surface. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Program",

  async render(container, params, ctx) {
    const programId = params.programId;

    container.innerHTML = "";
    container.append(c.pageHead(`Program ${programId}`,
      "The persisted program record and its scope surface. Scope is shown verbatim from the snapshot; this screen never normalizes, widens or re-derives a match.",
      [
        c.button("Set as context", {onClick: () => {
          ctx.store.set({programId, programLabel: program.name || programId});
          c.toast(`Program ${program.name || programId} set as display context`, "info");
        }}),
        c.button("Back to programs", {variant: "ghost", onClick: () => ctx.router.go("programs")}),
      ]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let program;
    try {
      program = await get(`/api/programs/${programId}`);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";
    ctx.store.state.programLabel = program.name || programId;

    const scope = program.scope || {};
    const inScope = scope.in_scope || [];
    const outScope = scope.out_of_scope || scope.excluded || [];

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("In scope", inScope.length, "assets declared in scope"),
      c.metric("Out of scope", outScope.length, "assets excluded", "warn"),
      c.metric("Asset types", new Set(inScope.map((asset) => asset.asset_type)).size, "distinct types"),
      c.metric("Reward", program.reward?.has_bounty
        ? `${program.reward.min_reward ?? "—"} – ${program.reward.max_reward ?? "—"} ${program.reward.currency || ""}`
        : "no bounty", program.reward?.has_bounty ? "declared reward range" : "program declares no reward")));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Program record", c.keyValue([
        ["program_id", program.program_id, {mono: true}],
        ["name", program.name],
        ["platform", program.platform, {mono: true}],
        ["status", program.record_status ?? program.status],
        ["url", program.url, {mono: true, break: true}],
        ["last_reviewed", c.maybeDate(program.last_reviewed)],
        ["notes", program.notes || "—"],
      ]))));

    /* -- in scope ------------------------------------------------------ */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("In scope", inScope.length
        ? c.table(
          [
            {key: "value", label: "Asset", mono: true},
            {key: "asset_type", label: "Type", mono: true},
            {key: "authoritative_value", label: "Authoritative value", mono: true},
            {key: "description", label: "Description"},
          ],
          inScope.map((asset) => ({
            ...asset,
            description: c.truncate(asset.description, 120),
          })),
          {onRowClick: (asset) => c.openDrawer(`Asset: ${asset.value}`, [
            c.propertiesCard("Scope asset", asset),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: " · scope membership, not authorization"})),
          ])})
        : c.empty("No in-scope assets", "This program's snapshot declares no in-scope asset."))));

    /* -- out of scope -------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Out of scope", outScope.length
        ? c.table(
          [
            {key: "value", label: "Asset", mono: true},
            {key: "asset_type", label: "Type", mono: true},
            {key: "description", label: "Description"},
          ],
          outScope.map((asset) => ({
            ...asset,
            description: c.truncate(asset.description, 120),
          })),
          {onRowClick: (asset) => c.openDrawer(`Excluded: ${asset.value}`, [
            c.propertiesCard("Excluded asset", asset),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: " · excluded by the snapshot; this screen cannot un-exclude it"})),
          ])})
        : c.empty("No out-of-scope assets", "This program's snapshot declares no excluded asset."))));

    /* -- restrictions -------------------------------------------------- */
    const restrictions = scope.restrictions || program.restrictions || [];
    if (restrictions.length) {
      holder.append(c.el("div", {style: "margin-top:16px"},
        c.card("Scope restrictions", c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap"},
          ...restrictions.map((restriction) =>
            c.badge(typeof restriction === "string" ? restriction : (restriction.restriction || restriction.kind), "warn"))))));
    }

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Scope is not authorization", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "Everything above comes from a persisted snapshot. An asset listed in scope may be researched; researching it still needs an approved task, an admitted envelope and the frozen execution route. No row on this screen is a permission."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"))))));
  },
};
