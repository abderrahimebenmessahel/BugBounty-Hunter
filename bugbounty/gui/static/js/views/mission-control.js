/**
 * views/mission-control.js — the landing screen.
 *
 * Renders the campaign buckets, KPIs, target intelligence funnel, research
 * bottlenecks and recent activity.  Everything is derived from persisted
 * records; when the campaign registry is empty the screen says so plainly
 * rather than fabricating a demo campaign.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows, isEmpty} from "./common.js";

const BUCKET_TONE = {
  active: "info", blocked: "danger", "awaiting approval": "warn",
  "awaiting authorization": "warn", executing: "info",
  "needs-more-evidence": "warn", completed: "ok", expired: "neutral",
  "failed-closed": "danger",
};

export default {
  title: "Mission Control",

  async render(container, params, ctx) {
    const payload = await get("/api/mission-control");

    container.innerHTML = "";
    container.append(c.pageHead(
      "Mission Control",
      "One read-only picture of every campaign, its evidence funnel and the next decision the operator owes. No value on this screen is an authorization fact.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const grid = c.el("div", {class: "bbh-grid", "data-cols": "4"});
    container.append(grid);

    /* -- KPI tiles ----------------------------------------------------- */
    const kpis = rows(payload, "kpis");
    if (!kpis.length) {
      grid.append(c.el("div", {class: "bbh-span-full"},
        c.empty("No campaign KPIs", "The campaign registry holds no records, so no key indicator can be derived.")));
    } else {
      for (const kpi of kpis) {
        grid.append(c.el("div", {},
          c.metric(kpi.label, kpi.value, kpi.provenance || "DETERMINISTIC",
            kpi.value > 0 ? "accent" : null),
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge(kpi.provenance))));
      }
    }

    /* -- target intelligence funnel ------------------------------------ */
    const intel = payload.target_intelligence || {};
    const funnel = c.card("Target intelligence funnel", c.el("div", {class: "bbh-grid", "data-cols": "3"},
      c.metric("Discovered", intel.discovered ?? 0, "hosts derived from persisted observed links"),
      c.metric("Scope-valid", intel.scope_valid ?? 0, "matched against a persisted scope snapshot"),
      c.metric("Evidence-supported", intel.evidence_supported ?? 0, "has retained evidence"),
      c.metric("Awaiting evidence", intel.awaiting_evidence ?? 0, "scope-valid but no retained evidence"),
      c.metric("Selected", intel.selected ?? 0, "chosen by the deterministic selection rule"),
      c.metric("Authorized", intel.authorized ?? 0, "covered by an admitted authorization envelope")));
    container.append(c.el("div", {class: "bbh-grid", "data-cols": "2", style: "margin-top:16px"},
      funnel, c.card("Three target concepts, never merged",
        c.el("div", {}, ...[
          ["IN_SCOPE", "A scope snapshot says this asset is in scope. Scope alone is not evidence."],
          ["EVIDENCE_SUPPORTED", "Retained evidence mentions this asset. Evidence alone is not authorization."],
          ["AUTHORIZED", "An admitted envelope covers this asset for a named capability and budget."],
        ].map(([label, text]) => c.el("div", {style: "margin-bottom:12px"},
          c.badge(label, label === "AUTHORIZED" ? "ok" : "info"),
          c.el("div", {class: "bbh-small bbh-muted", text: text})))),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · operator_dashboard.TARGET_CONCEPTS"})))));

    /* -- what actually persists, beside the registry ------------------- */
    const persisted = payload.persisted_counts;
    if (persisted) {
      container.append(c.section("Persisted records", c.el("div", {class: "bbh-grid", "data-cols": "4"},
        c.metric("Program records", persisted.programs ?? 0, "files under data/programs"),
        c.metric("Campaign roots", persisted.campaign_roots ?? 0, "directories under data"),
        c.metric("Registered campaigns", persisted.registered_campaigns ?? 0, "campaign-manager registry"),
        c.metric("campaign_* entries", persisted.campaign_prefixed_entries ?? 0, "files and directories"),
        c.el("div", {class: "bbh-span-full bbh-small bbh-muted"},
          c.el("p", {text: "The registry counts the campaigns it was asked to register; the campaign roots are the directories the operator produced. Both are listed because they answer different questions, and neither stands in for the other."}),
          persisted.campaign_prefixed_entries !== persisted.campaign_roots
            ? c.el("p", {text: `The ${persisted.campaign_prefixed_entries} campaign_* entries include ${persisted.campaign_prefixed_entries - persisted.campaign_roots} that are not campaign roots (the registry store ${persisted.registry_directory || ""} and any loose files), so the glob count and the root count legitimately differ.`})
            : null),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge(persisted.provenance || "DETERMINISTIC")))));
    }

    /* -- campaign buckets ---------------------------------------------- */
    const buckets = rows(payload, "buckets");
    container.append(c.section("Campaign buckets", c.el("div", {class: "bbh-grid", "data-cols": "3"},
      buckets.map((bucket) => {
        const card = c.card(`${bucket.bucket} (${bucket.count})`,
          bucket.count === 0
            ? c.el("div", {class: "bbh-small bbh-muted", text: "No campaigns in this bucket."})
            : c.el("div", {}, ...bucket.campaigns.slice(0, 4).map((campaign) =>
                c.el("div", {style: "display:flex;gap:8px;align-items:center;margin-bottom:6px"},
                  c.link(c.truncate(campaign.campaign_id || campaign.id, 26), "campaign-detail",
                    {campaignId: campaign.campaign_id || campaign.id}),
                  c.statusBadge(campaign.state || campaign.status || "unknown"))),
              bucket.count > 4
                ? c.el("div", {class: "bbh-tiny bbh-muted", text: `+ ${bucket.count - 4} more`})
                : null),
          {actions: c.badge(bucket.count === 0 ? "EMPTY" : String(bucket.count), BUCKET_TONE[bucket.bucket] || "neutral")});
        return card;
      }))));

    /* -- bottlenecks --------------------------------------------------- */
    const bottlenecks = rows(payload, "bottlenecks");
    container.append(c.section("Research bottlenecks", bottlenecks.length
      ? c.table(
        [
          {key: "category", label: "Semantic category", mono: true},
          {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "AVAILABLE" ? "ok" : "warn")},
          {key: "classification", label: "Class", mono: true},
          {key: "reason", label: "Reason"},
        ],
        bottlenecks,
        {onRowClick: (row) => c.openDrawer(`Bottleneck: ${row.category}`, [
          c.propertiesCard("Detail", row),
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")),
        ])})
      : c.empty("No bottlenecks recorded", "No requirement currently blocks the research loop.")));

    /* -- activity ------------------------------------------------------ */
    const activity = rows(payload, "activity");
    container.append(c.section("Recent activity", activity.length
      ? c.timeline(activity.map((event) => ({
          timestamp: event.epoch ? new Date(event.epoch * 1000).toISOString() : null,
          title: `${event.event_type} · ${event.actor}`,
          detail: event.detail,
          provenance: event.source === "live_event_ledger" ? "TRUSTED_EVIDENCE" : event.source,
          origin: event.source,
        })))
      : c.empty("No activity recorded", "The live event ledger and campaign audit trails are empty.")));

    /* -- next actions -------------------------------------------------- */
    const next = rows(payload, "next_actions");
    container.append(c.section("Next operator decisions", next.length
      ? c.el("div", {}, ...next.map((action) => c.el("div", {class: "bbh-card", style: "margin-bottom:8px"},
          c.el("div", {class: "bbh-card-body"},
            c.el("div", {style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap"},
              c.badge(action.classification || "READ-ONLY"),
              c.el("strong", {text: action.title || action.action || "Decision"})),
            c.el("div", {class: "bbh-small bbh-muted", text: action.reason || action.detail || ""}),
            action.campaign_id
              ? c.link("Open campaign", "campaign-detail", {campaignId: action.campaign_id})
              : null))))
      : c.empty("No pending operator decisions", "Nothing is waiting on a human right now. New decisions appear here the moment a campaign reaches an approval, authorization or evidence gate.")));

    container.append(viewFooter(payload));
  },
};

function viewFooter(payload) {
  const lines = [];
  if (payload.network_requests_made_by_this_view !== undefined) {
    lines.push(["network_requests_made_by_this_view", String(payload.network_requests_made_by_this_view)]);
  }
  if (payload.authority_created_by_this_view !== undefined) {
    lines.push(["authority_created_by_this_view", String(payload.authority_created_by_this_view)]);
  }
  return c.el("div", {class: "bbh-card"},
    c.el("div", {class: "bbh-card-body"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "View declaration"}),
        c.el("span", {class: "bbh-section-rule"})),
      c.keyValue(lines)));
}
