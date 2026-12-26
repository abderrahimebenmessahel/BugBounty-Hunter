/** views/ai-reasoning.js — the AI provenance centre. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "AI Reasoning",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("AI Reasoning Center",
      "Every AI-sourced statement the engine persisted, kept strictly separate from deterministic and authorized facts. Design B: the AI produces analysis only. No AI output is a scope statement, an approval, an authorization or a finding.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let hypotheses, workflows;
    try {
      [hypotheses, workflows] = await Promise.all([
        get("/api/hypotheses"), get("/api/workflows"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const hp = rows(hypotheses, "hypotheses");
    const wf = rows(workflows, "workflows").filter((row) => row.hypothesis_count > 0 || row.assessment_count > 0);
    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("AI hypotheses", hp.length, "AI-proposed vulnerability hypotheses"),
      c.metric("Requiring verification", hp.filter((row) => row.requires_verification).length, "cannot be reported unchecked", "warn"),
      c.metric("Workflows with analysis", wf.length, "workflows holding AI-derived content"),
      c.metric("Deterministic workflows", rows(workflows, "workflows").length - wf.length, "no AI content at all", "ok")));

    /* -- the separation rule ------------------------------------------- */
    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "2", style: "margin-top:16px"},
      c.card("What AI output is", c.el("ul", {class: "bbh-small"},
        ...["Analysis results and rationale for a hypothesis",
            "Candidate vulnerability suggestions from persisted evidence",
            "Confidence breakdowns computed deterministically from AI-sourced candidates",
            "Always labelled AI-PROPOSED or AI-DERIVED, with the source record attached"].map((line) => c.el("li", {text: line})))),
      c.card("What AI output is not", c.el("ul", {class: "bbh-small"},
        ...["Never a scope statement — scope comes from a persisted snapshot",
            "Never an approval — approvals are recorded by the operator out of band",
            "Never an authorization — envelopes are issued by the authority",
            "Never a finding — a hypothesis requires verification before it can be reported"].map((line) => c.el("li", {text: line}))))));

    /* -- AI statements ------------------------------------------------- */
    if (!hp.length) {
      holder.append(c.el("div", {style: "margin-top:16px"},
        c.empty("No AI reasoning persisted",
          "No AI-sourced statement exists in the stores. When the analysis stage produces one, it appears here with its provenance record and its confidence breakdown.")));
    } else {
      for (const item of hp) {
        holder.append(c.el("div", {class: "bbh-card", style: "margin-top:12px"},
          c.el("div", {class: "bbh-card-head"},
            c.el("span", {class: "bbh-card-title", text: c.truncate(item.title, 70)}),
            c.el("div", {class: "bbh-card-actions"},
              c.provenanceBadge("AI-PROPOSED"),
              c.badge(`confidence ${item.confidence}`, "info"))),
          c.el("div", {class: "bbh-card-body"},
            c.el("div", {class: "bbh-small bbh-muted", text: item.description || item.rationale || "—"}),
            c.el("div", {class: "bbh-prov"}, c.el("span",
              {text: "NON-AUTHORITATIVE — this statement cannot be quoted where an authorization fact is expected"})),
            c.el("div", {style: "margin-top:10px"},
              c.button("Open record", {small: true, onClick: () => c.openDrawer(item.title, [
                c.propertiesCard("AI record", item),
                c.el("div", {class: "bbh-prov"}, c.provenanceBadge("AI-PROPOSED")),
              ])})))));
      }
    }

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Provenance labels never merged", c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap"},
        ...["AI-PROPOSED", "AI-DERIVED", "DETERMINISTIC", "TRUSTED_EVIDENCE",
            "HUMAN APPROVED", "AUTHORIZED", "EXECUTED"].map((label) =>
          c.provenanceBadge(label))))));
  },
};
