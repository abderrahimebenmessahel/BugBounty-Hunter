/**
 * views/campaign-detail.js — one campaign, ten tabs.
 *
 * Each tab fetches its own sub-route so a slow evidence payload never blocks
 * the overview, and every tab carries the view declaration
 * (network_requests / authority_created) at the bottom.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";
import {perform} from "./actions.js";

const TABS = [
  {key: "overview", label: "Overview", route: ""},
  {key: "readiness", label: "Readiness", route: "/readiness"},
  {key: "targets", label: "Targets", route: "/targets"},
  {key: "evidence", label: "Evidence", route: "/evidence"},
  {key: "graph", label: "Graph", route: "/graph"},
  {key: "timeline", label: "Timeline", route: "/timeline"},
  {key: "research", label: "Research loop", route: "/research-loop"},
  {key: "ai", label: "AI", route: "/ai"},
  {key: "authorization", label: "Authorization", route: "/authorization"},
  {key: "replay", label: "Replay", route: "/replay"},
  {key: "audit", label: "Audit", route: "/audit"},
];

const COLUMN_SETS = {
  targets: [
    {key: "target_url", label: "Target", mono: true},
    {key: "scope_status", label: "Scope", render: (row) => c.badge(row.scope_status, "ok")},
    {key: "evidence_status", label: "Evidence", render: (row) => c.badge(row.evidence_status || "NONE", "neutral")},
    {key: "selection_status", label: "Selected", render: (row) => c.badge(row.selection_status || "not selected", "info")},
    {key: "authorization_status", label: "Authorized", render: (row) => c.badge(row.authorization_status, row.authorization_status === "AUTHORIZED" ? "ok" : "warn")},
  ],
  evidence: [
    {key: "evidence_result_id", label: "Result id", mono: true},
    {key: "method", label: "Method", mono: true},
    {key: "fingerprint", label: "Fingerprint", mono: true},
    {key: "provenance_classification", label: "Provenance", render: (row) => c.badge(row.provenance_classification)},
  ],
  audit: [
    {key: "timestamp", label: "When", render: (row) => c.relativeTime(row.timestamp || row.epoch)},
    {key: "actor", label: "Actor", mono: true},
    {key: "event", label: "Event"},
    {key: "detail", label: "Detail"},
  ],
};

export default {
  title: "Campaign",

  async render(container, params, ctx) {
    const campaignId = params.campaignId;
    const activeTab = params.tab || "overview";

    container.innerHTML = "";
    container.append(c.pageHead(`Campaign ${c.truncate(campaignId, 24)}`,
      "Every tab below is a separate read-only view over the same persisted campaign record. Nothing on this page widens scope, increases a budget or contacts a target.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    /* -- the record itself, needed for the header strip ----------------- */
    let campaign = null;
    try {
      campaign = await get(`/api/campaigns/${campaignId}`);
    } catch (err) {
      container.append(c.errorPanel(err,
        "The campaign record could not be loaded. If it does not exist in the registry, no tab below can be populated — an absent record is never filled with substitute data."));
      return;
    }

    container.append(c.el("div", {class: "bbh-card", style: "margin-bottom:16px"},
      c.el("div", {class: "bbh-card-body"},
        c.el("div", {style: "display:flex;gap:12px;flex-wrap:wrap;align-items:center"},
          c.statusBadge(campaign.state || campaign.status || "unknown"),
          c.badge(campaign.capability_id || campaign.capability || "no capability", "info"),
          c.el("span", {class: "bbh-small bbh-muted", text: `program ${campaign.program_id || "—"}`}),
          campaign.objective ? c.el("span", {class: "bbh-small bbh-mono bbh-muted", text: `objective: ${campaign.objective}`}) : null,
          c.el("div", {style: "margin-left:auto;display:flex;gap:8px"},
            stateActions(campaign, ctx))))));

    /* -- tabs ----------------------------------------------------------- */
    const tabItems = TABS.map((tab) => ({
      key: tab.key, label: tab.label,
      onSelect: (key) => { params.tab = key; this.render(container, params, ctx); },
    }));
    container.append(c.tabs(tabItems, activeTab));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    const tab = TABS.find((item) => item.key === activeTab) || TABS[0];
    try {
      const payload = await get(`/api/campaigns/${campaignId}${tab.route}`);
      holder.innerHTML = "";
      renderTab(holder, activeTab, payload, campaignId, ctx);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
    }
  },
};

function stateActions(campaign, ctx) {
  const state = campaign.state || campaign.status || "";
  const buttons = [];
  if (/awaiting|paused/i.test(state)) {
    buttons.push(c.button("Resume", {variant: "primary", small: true, onClick: () =>
      perform("resume", {campaign_id: campaign.campaign_id}, {campaign_id: campaign.campaign_id}, () => rerender(ctx))}));
  }
  if (!/closed|expired|failed/i.test(state)) {
    buttons.push(c.button("Pause", {small: true, onClick: () =>
      perform("pause", {campaign_id: campaign.campaign_id}, {campaign_id: campaign.campaign_id}, () => rerender(ctx))}));
    buttons.push(c.button("Close", {variant: "danger", small: true, onClick: () =>
      perform("close", {campaign_id: campaign.campaign_id}, {campaign_id: campaign.campaign_id}, () => rerender(ctx))}));
  }
  return buttons;
}

function rerender(ctx) {
  if (ctx && ctx.router) ctx.router.render(document.getElementById("view"), ctx);
}

function renderTab(holder, key, payload, campaignId, ctx) {
  const declaration = viewDeclaration(payload);

  switch (key) {
    case "overview": {
      holder.append(c.el("div", {class: "bbh-grid", "data-cols": "2"},
        c.card("Campaign record", c.keyValue([
          ["campaign_id", payload.campaign_id, {mono: true, break: true}],
          ["program_id", payload.program_id, {mono: true}],
          ["state", payload.state || payload.status],
          ["capability_id", payload.capability_id || payload.capability, {mono: true, break: true}],
          ["objective", payload.objective, {mono: true, break: true}],
          ["created_at", c.maybeDate(payload.created_at)],
          ["updated_at", c.maybeDate(payload.updated_at)],
        ])),
        c.card("Authorization & approval", c.keyValue([
          ["approval_reference", payload.approval_reference || "—", {mono: true, break: true}],
          ["envelope_id", payload.envelope_id || "no envelope received", {mono: true, break: true}],
          ["authorized", payload.authorized ? "yes" : "no"],
          ["requests_consumed", String(payload.requests_consumed ?? 0)],
          ["max_total_requests", String(payload.max_total_requests ?? 0)],
          ["stop_reason", payload.stop_reason || "—"],
        ]))));
      if (payload.derived_state) {
        holder.append(c.el("div", {style: "margin-top:16px"},
          c.card("Derived state (read-only)", c.keyValue(Object.entries(payload.derived_state).map(([k, v]) =>
            [k, v === null || typeof v === "object" ? JSON.stringify(v) : String(v), {mono: true, break: true}])))));
      }
      break;
    }
    case "readiness": {
      const checks = rows(payload, "checks") || rows(payload, "readiness_checks");
      if (!checks.length) {
        holder.append(c.empty("No readiness checks", "The campaign has not reached a state with computable readiness."));
      } else {
        holder.append(c.table(
          [
            {key: "name", label: "Gate"},
            {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "PASS" || row.status === "READY" ? "ok" : "warn")},
            {key: "detail", label: "Detail"},
          ],
          checks));
      }
      break;
    }
    case "graph": {
      const nodes = rows(payload, "nodes");
      const edges = rows(payload, "edges");
      if (!nodes.length && !edges.length) {
        holder.append(c.empty("No evidence graph", "This campaign has no retained evidence from which a graph could be derived."));
      } else {
        const wrap = document.createElement("div");
        wrap.className = "bbh-graph-wrap";
        wrap.style.height = "clamp(420px, 62vh, 680px)";
        holder.append(wrap);
        import("../graph.js").then((module) => module.renderGraph(wrap, {nodes, edges}));
      }
      break;
    }
    case "timeline": {
      const events = rows(payload, "events") || rows(payload, "timeline");
      holder.append(events.length
        ? c.timeline(events.map((event) => ({
            timestamp: event.timestamp || (event.epoch ? new Date(event.epoch * 1000).toISOString() : null),
            title: `${event.event_type || event.event || "event"} · ${event.actor || "—"}`,
            detail: event.detail || "",
            provenance: event.provenance,
          })))
        : c.empty("No campaign events", "The campaign audit trail is empty; no transition has been recorded yet."));
      break;
    }
    case "research": {
      const loop = rows(payload, "stages") || rows(payload, "steps");
      holder.append(loop.length
        ? c.table(
          [
            {key: "stage", label: "Stage"},
            {key: "status", label: "Status", render: (row) => c.badge(row.status, row.status === "complete" ? "ok" : "warn")},
            {key: "detail", label: "Detail"},
          ],
          loop)
        : c.card("Research loop", c.propertiesCard("Loop state", payload, ["state", "next_stage", "blocking_gate", "note"])));
      break;
    }
    case "ai": {
      const items = rows(payload, "statements") || rows(payload, "ai") || rows(payload, "analyses");
      if (!items.length) {
        holder.append(c.empty("No AI reasoning recorded",
          "No AI-sourced statement is persisted for this campaign. When one is, it appears here labelled NON-AUTHORITATIVE and never where an authorization fact would be expected."));
      } else {
        for (const item of items) {
          holder.append(c.card(item.title || item.kind || "AI statement", [
            c.el("div", {style: "margin-bottom:8px"}, c.provenanceBadge(item.provenance || "AI-DERIVED")),
            c.el("div", {class: "bbh-small", text: item.detail || item.content || item.rationale || ""}),
            c.el("div", {class: "bbh-prov"}, c.el("span",
              {text: "NON-AUTHORITATIVE — AI-derived content is never an authorization fact"})),
          ]));
        }
      }
      break;
    }
    case "authorization": {
      // The operation the operator is reviewing, row by row: the authorized
      // envelope once one is received, otherwise the prepared proposal with
      // its missing operator inputs.  Both come from the same read-only
      // payload; nothing here can select a target, mint an envelope or
      // widen anything, and the paste-to-receive control below stays the
      // only way an envelope enters the engine.
      const authRows = (payload.rows || []).map((row) => [
        row.label,
        row.value,
        {mono: /identity|fingerprint|envelope_id|target|op-|env-/.test(row.label),
         break: String(row.value).length > 60,
         title: row.unavailable ? "unavailable — not present in persisted records" : row.provenance},
      ]);
      holder.append(c.el("div", {class: "bbh-grid", "data-cols": "2"},
        c.card("Authorization state", c.keyValue([
          ["envelope_id", payload.envelope_id || "no envelope received", {mono: true, break: true}],
          ["authorized", payload.authorized ? "yes" : "no"],
          ["capability_id", payload.capability_id || "—", {mono: true, break: true}],
          ["scope_pinned_to", payload.scope_pinned_to || payload.target_url || "—", {mono: true, break: true}],
          ["max_total_requests", String(payload.max_total_requests ?? 0)],
          ["expires_at", c.maybeDate(payload.expires_at)],
        ])),
        c.card("Receive an envelope (AUTHORIZED INPUT)", [
          c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
            text: "Paste an envelope that the authorization authority issued outside the engine. This interface receives and validates it; it never constructs, widens or re-issues one."}),
          c.el("textarea", {class: "bbh-input", style: "width:100%;height:110px;font-family:var(--font-mono);font-size:11px;padding:8px",
            attrs: {"aria-label": "Authorization envelope JSON"}, placeholder: '{"envelope_id": …, "capability_id": …, …}'}),
          c.el("div", {style: "display:flex;gap:8px;margin-top:10px"},
            c.button("Receive envelope", {variant: "primary", onClick: (event) => {
              const textarea = event.target.closest(".bbh-card").querySelector("textarea");
              let parsed;
              try { parsed = JSON.parse(textarea.value); }
              catch { c.toast("Envelope is not valid JSON", "danger"); return; }
              perform("receive_envelope",
                {campaign_id: campaignId, envelope_id: parsed.envelope_id || "(unsupplied)"},
                {campaign_id: campaignId, envelope: parsed},
                () => rerender(ctx));
            }})),
        ])));
      // The exact operation, every row, in one place: the proposal and its
      // missing operator inputs while blocked, the granted envelope after.
      holder.append(c.el("div", {style: "margin-top:12px"},
        c.card(payload.authorized ? "Authorized operation" : "Prepared operation awaiting final approval",
          authRows.length ? c.keyValue(authRows) : c.empty("No operation rows", "The view returned no rows."))));
      if (!payload.authorized) {
        holder.append(c.el("div", {class: "bbh-small bbh-muted", style: "margin-top:8px"},
          {text: "Offline validation of this preparation is complete. Live authorization is not: the two references above are supplied by you, out of band, and only your confirmation of the issued envelope precedes any request."}));
      }
      break;
    }
    case "replay": {
      holder.append(c.card("Replay", [
        c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
          text: "Replay re-derives the deterministic sequence from the persisted record. It produces no new request and creates no authority."}),
        c.keyValue([
          ["replayable", payload.replayable ? "yes" : "no"],
          ["deterministic", payload.deterministic ? "yes" : "no"],
          ["steps", String((payload.steps || []).length)],
          ["integrity", payload.integrity || "—"],
        ]),
        payload.steps?.length ? c.el("div", {style: "margin-top:12px"}, c.table(
          [{key: "step", label: "Step"}, {key: "result", label: "Result"}],
          payload.steps.map((step, index) => ({step: `#${index + 1} ${step.step || step.name || ""}`, result: step.result || step.status || "—"})))) : null,
        c.el("div", {style: "margin-top:12px"}, c.button("Verify replay", {onClick: () =>
          perform("replay", {campaign_id: campaignId}, {campaign_id: campaignId}, () => rerender(ctx))})),
      ]));
      break;
    }
    case "audit": {
      const events = rows(payload, "events") || rows(payload, "audit");
      holder.append(events.length
        ? c.table(COLUMN_SETS.audit, events)
        : c.empty("Audit trail empty", "No audit event is persisted for this campaign yet."));
      holder.append(c.el("div", {style: "margin-top:12px"},
        c.button("Export audit trail", {onClick: () => c.toast("Audit export opens in the Audit Center", "info")})));
      break;
    }
    default: {
      const columns = COLUMN_SETS[key];
      const listKey = key === "targets" ? "targets" : key === "evidence" ? "evidence" : "items";
      const list = rows(payload, listKey);
      holder.append(list.length
        ? c.table(columns, list, {onRowClick: (row) => c.openDrawer(`${key} record`, [
            c.propertiesCard("Record", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")),
          ])})
        : c.empty(`No ${key} recorded`, `No persisted ${key} exists for this campaign.`));
    }
  }

  if (declaration) holder.append(declaration);
}

function viewDeclaration(payload) {
  const lines = [];
  if (payload?.network_requests_made_by_this_view !== undefined) {
    lines.push(["network_requests_made_by_this_view", String(payload.network_requests_made_by_this_view)]);
  }
  if (payload?.authority_created_by_this_view !== undefined) {
    lines.push(["authority_created_by_this_view", String(payload.authority_created_by_this_view)]);
  }
  if (!lines.length) return null;
  return c.el("div", {class: "bbh-card", style: "margin-top:16px"},
    c.el("div", {class: "bbh-card-body"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "View declaration"}),
        c.el("span", {class: "bbh-section-rule"})),
      c.keyValue(lines)));
}
