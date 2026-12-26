/** views/capabilities.js — the capability matrix. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Capability Matrix",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Capability Matrix",
      "Every capability the engine knows, the semantics it requires, the evidence it has and is missing, and the approval and authorization obligations that must be satisfied before it can run. A capability missing evidence cannot be unlocked from this screen — the evidence has to be acquired first.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get("/api/capabilities");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const capabilities = rows(payload, "capabilities");
    holder.innerHTML = "";

    if (!capabilities.length) {
      holder.append(c.empty("No capabilities declared",
        "The capability matrix is empty. Capabilities are declared by the engine; this screen lists them and never defines one."));
      return;
    }

    const ready = capabilities.filter((row) => !/EVIDENCE-REQUIRED|MISSING/i.test(row.current_readiness || ""));
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Capabilities", capabilities.length, "declared capabilities"),
      c.metric("Evidence ready", ready.length, "no required semantic missing", "ok"),
      c.metric("Evidence required", capabilities.length - ready.length, "at least one semantic unestablished", "warn"),
      c.metric("Execution route", "Phase 31", "the only controlled route, frozen")));

    for (const capability of capabilities) {
      const evidenceReady = !/EVIDENCE-REQUIRED|MISSING/i.test(capability.current_readiness || "");
      holder.append(c.el("div", {class: "bbh-card", style: "margin-top:12px"},
        c.el("div", {class: "bbh-card-head"},
          c.el("span", {class: "bbh-card-title bbh-mono", text: capability.capability}),
          c.el("div", {class: "bbh-card-actions"},
            c.badge(capability.current_readiness, evidenceReady ? "ok" : "warn"),
            capability.non_authoritative ? c.badge("NON-AUTHORITATIVE", "trust") : null)),
        c.el("div", {class: "bbh-card-body"},
          c.el("div", {class: "bbh-grid", "data-cols": "3"},
            c.card("Required semantics", c.el("div", {style: "display:flex;gap:6px;flex-wrap:wrap"},
              ...(capability.required_semantics || []).map((semantic) => c.badge(semantic, "info")))),
            c.card("Evidence available", (capability.available_evidence || []).length
              ? c.el("div", {style: "display:flex;gap:6px;flex-wrap:wrap"},
                  ...capability.available_evidence.map((semantic) => c.badge(semantic, "ok")))
              : c.el("div", {class: "bbh-small bbh-muted", text: "None established yet."})),
            c.card("Evidence missing", (capability.missing_evidence || []).length
              ? c.el("div", {style: "display:flex;gap:6px;flex-wrap:wrap"},
                  ...capability.missing_evidence.map((semantic) => c.badge(semantic, "danger")))
              : c.el("div", {class: "bbh-small bbh-muted", text: "Nothing missing."}))),
          c.el("div", {class: "bbh-grid", "data-cols": "2", style: "margin-top:12px"},
            c.card("Approval requirement", c.el("ul", {class: "bbh-small"},
              ...(capability.approval_requirement || []).map((line) => c.el("li", {text: line})))),
            c.card("Authorization requirement", c.el("ul", {class: "bbh-small"},
              ...(capability.authorization_requirement || []).map((line) => c.el("li", {text: line}))))),
          c.el("div", {class: "bbh-prov", style: "margin-top:10px"},
            c.el("span", {class: "bbh-tiny bbh-mono bbh-muted", text: capability.execution_route || "—"}),
            c.el("span", {text: " · objective "}), c.el("span", {class: "bbh-tiny bbh-mono", text: capability.objective || "—"})))));
    }
  },
};
