/**
 * views/campaigns.js — campaign registry list.
 *
 * The registry under data/campaign_manager is the store CampaignManager owns.
 * It is currently empty — that is a fact about the persisted state, not a gap
 * in the UI, so the screen shows an honest empty state plus the bounded
 * sessions that DO exist, so the operator is never left staring at nothing.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";
import {perform} from "./actions.js";

export default {
  title: "Campaigns",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Campaigns",
      "Campaigns registered with the campaign manager. A campaign is a bounded research session for one persisted program; creating one registers the record and nothing else.",
      [c.button("New campaign", {variant: "primary", onClick: () => newCampaign(container, ctx)})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/campaigns");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const campaigns = rows(payload, "campaigns");
    holder.innerHTML = "";

    if (!campaigns.length) {
      holder.append(c.empty("No campaigns registered",
        "The campaign manager registry holds no campaign records. No campaign was fabricated to fill this screen. Use “New campaign” to register one for a program that is already persisted, or explore the persisted research state below."));
    } else {
      holder.append(c.table(
        [
          {key: "campaign_id", label: "Campaign id", mono: true},
          {key: "program_name", label: "Program"},
          {key: "state", label: "State", render: (row) => c.statusBadge(row.state)},
          {key: "capability_id", label: "Capability", mono: true},
          {key: "objective", label: "Objective", mono: true},
          {key: "created_at", label: "Created", render: (row) => c.relativeTime(row.created_at)},
        ],
        campaigns,
        {onRowClick: (row) => ctx.router ? ctx.router.go("campaign-detail", {campaignId: row.campaign_id}) : null}));
    }

    /* -- bounded autonomy sessions that exist outside the registry ----- */
    holder.append(c.el("div", {style: "margin-top:24px"},
      c.section("Bounded autonomy sessions (data/campaigns)", sessionsCard())));

    /* -- the honest split, stated in the UI ---------------------------- */
    holder.append(c.el("div", {style: "margin-top:8px"},
      c.card("Why two campaign stores?", [
        c.el("div", {class: "bbh-small"},
          c.el("p", {text: "The registry above is the CampaignManager's own store: campaigns created and gated through it. The bounded-autonomy sessions below are the frozen autonomy records written by earlier phases under data/campaigns. Both are shown because they are both real; neither is promoted to look like the other."}),
          c.el("p", {class: "bbh-muted", style: "margin-top:8px", text: payload.note || ""})),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")),
      ])));
  },
};

async function sessionsCard() {
  try {
    const payload = await get("/api/sessions");
    const sessions = rows(payload, "sessions");
    if (!sessions.length) {
      return c.empty("No bounded sessions", "No autonomy session records are persisted under data/campaigns.");
    }
    return c.table(
      [
        {key: "campaign_id", label: "Campaign id", mono: true},
        {key: "program_id", label: "Program", mono: true},
        {key: "capability_id", label: "Capability", mono: true},
        {key: "autonomy_level", label: "Autonomy", mono: true},
        {key: "requests_consumed", label: "Used", numeric: true},
        {key: "max_total_requests", label: "Budget", numeric: true},
        {key: "stop_reason", label: "Stop reason"},
      ],
      sessions,
      {onRowClick: (row) => c.openDrawer(`Session ${row.campaign_id}`, [
        c.propertiesCard("Session record", row),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
          c.el("span", {text: " · a session record is not an authorization"})),
      ])});
  } catch (err) {
    return c.errorPanel(err);
  }
}

function newCampaign(container, ctx) {
  const programInput = c.input("Program id (e.g. 13291)", "", {attrs: {"aria-label": "Program id"}});
  const capabilityInput = c.input("Capability id", "controlled_duplicate_parameter_observation", {attrs: {"aria-label": "Capability id"}});
  const objectiveInput = c.input("Objective", "duplicate_parameter_semantics", {attrs: {"aria-label": "Objective"}});

  c.openDrawer("Register a campaign", [
    c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:12px",
      text: "This registers a campaign record and a bounded session for a program that is already persisted. It does not create an authorization envelope, set a budget, select a target or issue any request."}),
    c.el("div", {style: "display:flex;flex-direction:column;gap:10px"},
      programInput, capabilityInput, objectiveInput),
    c.el("div", {class: "bbh-prov", style: "margin-top:12px"},
      c.provenanceBadge("LOCAL STATE CHANGE"),
      c.el("span", {text: " · classification per the backend action model"})),
  ], {
    footer: [
      c.button("Cancel", {onClick: () => c.closeDrawer()}),
      c.button("Register campaign", {variant: "primary", onClick: () => {
        const programId = programInput.value.trim();
        if (!programId) { c.toast("A persisted program id is required", "warn"); return; }
        c.closeDrawer();
        perform("create_campaign",
          {program_id: programId, capability: capabilityInput.value.trim(), objective: objectiveInput.value.trim()},
          {program_id: programId, capability_id: capabilityInput.value.trim(), objective: objectiveInput.value.trim()},
          () => ctx && ctx.router ? ctx.router.render(document.getElementById("view"), ctx) : null);
      }}),
    ],
  });
}
