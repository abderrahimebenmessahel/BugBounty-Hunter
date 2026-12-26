/** views/needs-evidence.js — the workspace for scope-valid targets without evidence. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Needs More Evidence",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Needs More Evidence",
      "Targets that are in scope but have no retained evidence, plus the campaigns parked in the needs-more-evidence bucket. These are the next acquisitions — each one still requires its own approved task and admitted envelope.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let targets, missionControl;
    try {
      [targets, missionControl] = await Promise.all([
        get("/api/targets"), get("/api/mission-control"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const all = rows(targets, "targets");
    const parked = all.filter((row) => row.scope_status === "IN_SCOPE" && !row.evidence_status);
    const buckets = rows(missionControl, "buckets");
    const nmeBucket = buckets.find((bucket) => bucket.bucket === "needs-more-evidence");
    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Scope-valid, no evidence", parked.length, "awaiting an acquisition"),
      c.metric("Programs affected", new Set(parked.map((row) => row.program_id)).size, "distinct programs"),
      c.metric("Campaigns parked", nmeBucket ? nmeBucket.count : 0, "in the needs-more-evidence bucket", "warn"),
      c.metric("Evidence-supported", all.filter((row) => row.evidence_status).length, "already have retained evidence", "ok")));

    if (!parked.length) {
      holder.append(c.empty("Nothing needs evidence",
        "Every scope-valid target already has retained evidence, or no scope-valid target exists. Either way the acquisition queue is empty — nothing was generated to fill it."));
    } else {
      holder.append(c.table(
        [
          {key: "hostname", label: "Hostname", mono: true},
          {key: "program_name", label: "Program"},
          {key: "scope_source_value", label: "Scope source", mono: true},
          {key: "match_kind", label: "Match", mono: true},
          {key: "authorization_status", label: "Authorization", render: (row) => c.badge(row.authorization_status, row.authorization_status === "AUTHORIZED" ? "ok" : "danger")},
        ],
        parked,
        {onRowClick: (row) => ctx.router.go("target-detail", {targetKey: row.target_url})}));
    }

    /* -- the acquisition checklist, per target concept ------------------ */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("What an acquisition requires", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "A target on this list is a lead, not a queue of requests. Turning one into evidence takes: an approved research task naming the exact target; an admitted envelope pinning the asset, capability and budget; the frozen Phase 31 route; and sixteen gates that stop on the first failure. This screen performs none of those steps — it shows which targets are waiting for them."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"))))));

    /* -- parked campaigns ---------------------------------------------- */
    if (nmeBucket && nmeBucket.count > 0) {
      holder.append(c.el("div", {style: "margin-top:16px"},
        c.section("Campaigns parked for more evidence", c.el("div", {}, ...nmeBucket.campaigns.map((campaign) =>
          c.el("div", {class: "bbh-card", style: "margin-bottom:8px"},
            c.el("div", {class: "bbh-card-body"},
              c.el("div", {style: "display:flex;gap:8px;align-items:center"},
                c.link(c.truncate(campaign.campaign_id || campaign.id, 26), "campaign-detail",
                  {campaignId: campaign.campaign_id || campaign.id}),
                c.statusBadge(campaign.state || campaign.status || "needs-more-evidence")),
              c.el("div", {class: "bbh-small bbh-muted", style: "margin-top:6px",
                text: campaign.reason || campaign.blocking_gate || "awaiting retained evidence before the loop may continue"}))))))))
    }
  },
};
