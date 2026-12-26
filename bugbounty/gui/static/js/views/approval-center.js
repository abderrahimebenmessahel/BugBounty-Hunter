/**
 * views/approval-center.js — pending human decisions.
 *
 * The center lists pending approvals.  Recording an approval from here binds
 * a reference to a decision the operator already made out of band; the GUI
 * never decides an approval itself.
 */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";
import {perform} from "./actions.js";

export default {
  title: "Approval Center",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Approval Center",
      "Every decision that is waiting on a human. An approval is a HUMAN DECISION action: this interface records the reference to a decision made out of band; it never makes the decision and never converts a refusal into a generic error.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/approval-center");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const pending = rows(payload, "pending_approvals");
    holder.innerHTML = "";

    if (!pending.length) {
      holder.append(c.empty("Nothing awaiting approval",
        "No persisted record is in a state that requires an operator approval. This is the real state of the stores — no pending item was invented to make the screen look active.",
        {action: c.button("Open campaigns", {onClick: () => { window.location.hash = "#/campaigns"; }})}));
    } else {
      holder.append(c.table(
        [
          {key: "campaign_id", label: "Campaign", mono: true},
          {key: "task_id", label: "Task", mono: true},
          {key: "kind", label: "Decision"},
          {key: "requested_at", label: "Requested", render: (row) => c.relativeTime(row.requested_at)},
          {key: "state", label: "State", render: (row) => c.statusBadge(row.state || "awaiting")},
        ],
        pending,
        {onRowClick: (row) => approvalDrawer(row, ctx)}));
    }

    if (payload.note) {
      holder.append(c.el("div", {class: "bbh-card", style: "margin-top:16px"},
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
            c.el("span", {text: ` · ${payload.note}`})))));
    }

    /* -- notifications feed, same decision surface --------------------- */
    holder.append(c.el("div", {style: "margin-top:24px"}, c.section("Notifications", notificationsCard())));
  },
};

async function notificationsCard() {
  try {
    const payload = await get("/api/notifications");
    const items = rows(payload, "notifications");
    if (!items.length) {
      return c.el("div", {class: "bbh-small bbh-muted",
        text: "No notifications. Every notification is derived from persisted state; none is produced speculatively."});
    }
    return c.timeline(items.map((item) => ({
      timestamp: item.timestamp || item.created_at,
      title: item.title || item.kind,
      detail: item.detail || item.body || "",
      provenance: item.provenance || "DETERMINISTIC",
    })));
  } catch (err) {
    return c.errorPanel(err);
  }
}

function approvalDrawer(row, ctx) {
  const referenceInput = c.input("Approval reference (recorded out of band)", "", {attrs: {"aria-label": "Approval reference"}});
  const rationaleInput = c.input("Rationale", "", {attrs: {"aria-label": "Rationale"}});

  c.openDrawer(`Approval: ${row.task_id || row.campaign_id}`, [
    c.propertiesCard("Pending decision", row, ["campaign_id", "task_id", "kind", "requested_at", "state", "detail"]),
    c.el("div", {class: "bbh-prov"}, c.provenanceBadge("HUMAN DECISION"),
      c.el("span", {text: " · the GUI records a reference; it never decides"})),
    c.el("div", {style: "margin-top:16px"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "Record the approval reference"})),
      c.el("div", {style: "display:flex;flex-direction:column;gap:10px"}, referenceInput, rationaleInput)),
  ], {
    footer: [
      c.button("Cancel", {onClick: () => c.closeDrawer()}),
      c.button("Record approval", {variant: "primary", onClick: () => {
        const reference = referenceInput.value.trim();
        if (!reference) { c.toast("An approval reference is required", "warn"); return; }
        c.closeDrawer();
        perform("record_approval",
          {campaign_id: row.campaign_id, task_id: row.task_id, reference},
          {campaign_id: row.campaign_id, task_id: row.task_id, approval_reference: reference,
           rationale: rationaleInput.value.trim()},
          () => { if (ctx && ctx.router) ctx.router.render(document.getElementById("view"), ctx); });
      }}),
    ],
  });
}
