/** views/replay.js — time machine: verify and replay deterministic sequences. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Time Machine",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Time Machine",
      "Replay re-derives a deterministic sequence from its persisted inputs and compares it against the recorded output. It produces no new request, debits no budget and creates no authority — replay is proof, not execution.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let campaigns;
    try {
      campaigns = await get("/api/campaigns");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const campaignRows = rows(campaigns, "campaigns");
    holder.innerHTML = "";

    if (!campaignRows.length) {
      holder.append(c.empty("Nothing to replay",
        "The campaign registry holds no campaign, so no deterministic sequence is available for replay. Register a campaign first; its replay tab appears here automatically.",
        {action: c.button("Open campaigns", {onClick: () => { window.location.hash = "#/campaigns"; }})}));
      return;
    }

    const selected = params.campaignId || campaignRows[0].campaign_id;
    holder.append(c.toolbar(
      c.el("label", {class: "bbh-tiny bbh-muted", text: "Campaign"}),
      c.select(campaignRows.map((row) => ({value: row.campaign_id, label: c.truncate(row.campaign_id, 30)})),
        selected, {label: "Campaign", onChange: (value) => { ctx.router.go("replay"); params.campaignId = value; load(value); }})));

    const result = document.createElement("div");
    holder.append(result);
    load(selected);

    async function load(campaignId) {
      result.innerHTML = "";
      result.append(c.skeleton(4));
      try {
        const payload = await get(`/api/campaigns/${campaignId}/replay`);
        result.innerHTML = "";
        renderReplay(result, payload, campaignId, ctx);
      } catch (err) {
        result.innerHTML = "";
        result.append(c.errorPanel(err));
      }
    }
  },
};

function renderReplay(host, payload, campaignId, ctx) {
  const steps = rows(payload, "steps") || rows(payload, "sequence");
  host.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
    c.metric("Replayable", payload.replayable ? "yes" : "no", payload.replayable ? "deterministic re-derivation possible" : "record cannot be re-derived", payload.replayable ? "ok" : "warn"),
    c.metric("Deterministic", payload.deterministic ? "yes" : "no", "same inputs ⇒ same outputs", payload.deterministic ? "ok" : "danger"),
    c.metric("Steps", steps.length, "recorded transitions"),
    c.metric("Integrity", payload.integrity || "—", "hash comparison of recorded vs re-derived"),
  ));

  host.append(c.el("div", {style: "margin-top:16px"},
    steps.length
      ? c.table(
        [
          {key: "index", label: "#", numeric: true},
          {key: "step", label: "Step"},
          {key: "result", label: "Recorded result"},
          {key: "replayed", label: "Replayed result"},
          {key: "match", label: "Match", render: (row) =>
            row.match === false ? c.badge("DIVERGENT", "danger") : c.badge("MATCH", "ok")},
        ],
        steps.map((step, index) => ({
          index: index + 1,
          step: step.step || step.name || step.transition || `step ${index + 1}`,
          result: step.result || step.recorded || step.status || "—",
          replayed: step.replayed || step.rederived || (step.match === false ? "diverged" : "identical"),
          match: step.match,
        })))
      : c.empty("No steps recorded", "The campaign persisted no deterministic sequence to replay.")));

  if (payload.divergences?.length) {
    host.append(c.el("div", {style: "margin-top:16px"},
      c.card("Divergences", c.el("div", {}, ...payload.divergences.map((divergence) =>
        c.el("div", {class: "bbh-error-panel", style: "margin-bottom:8px"},
          c.el("h4", {text: divergence.step || "divergence"}),
          c.el("div", {class: "bbh-small", text: divergence.detail || JSON.stringify(divergence)})))))));
  }

  host.append(c.el("div", {style: "margin-top:16px"},
    c.card("Replay is not execution", c.el("div", {class: "bbh-small"},
      c.el("p", {text: "Replay reads persisted inputs and re-runs the deterministic functions. It contacts no target. A replay that diverges is a defect report, never a license to re-execute."}),
      c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
        c.el("span", {text: ` · replay of ${campaignId}`}))))));
}
