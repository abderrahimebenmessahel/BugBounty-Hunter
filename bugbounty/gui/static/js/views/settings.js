/** views/settings.js — local UI settings and the action model reference. */

import * as c from "../components.js";
import {renderActionModel} from "./actions.js";

export default {
  title: "Settings",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Settings",
      "Local interface preferences and the backend action model. Nothing here is a security setting: theme, density and program context are display-only, and the action model is the backend's own description of what it will accept."));

    const holder = document.createElement("div");
    container.append(holder);

    /* -- appearance ---------------------------------------------------- */
    holder.append(c.card("Appearance", c.el("div", {class: "bbh-grid", "data-cols": "2"},
      c.el("div", {},
        c.el("div", {class: "bbh-section-head"},
          c.el("span", {class: "bbh-section-title", text: "Theme"}),
          c.el("span", {class: "bbh-section-rule"})),
        c.el("div", {class: "bbh-segmented"},
          c.el("button", {
            "aria-pressed": String(ctx.store.state.theme === "dark"),
            text: "Dark", onClick: () => { ctx.store.set({theme: "dark"}); ctx.store.applyTheme(); this.render(container, params, ctx); },
          }),
          c.el("button", {
            "aria-pressed": String(ctx.store.state.theme === "light"),
            text: "Light", onClick: () => { ctx.store.set({theme: "light"}); ctx.store.applyTheme(); this.render(container, params, ctx); },
          }))),
      c.el("div", {},
        c.el("div", {class: "bbh-section-head"},
          c.el("span", {class: "bbh-section-title", text: "Sidebar"}),
          c.el("span", {class: "bbh-section-rule"})),
        c.el("div", {class: "bbh-segmented"},
          c.el("button", {
            "aria-pressed": String(!ctx.store.state.collapsed),
            text: "Expanded", onClick: () => { ctx.store.set({collapsed: false}); document.getElementById("shell").dataset.collapsed = "false"; },
          }),
          c.el("button", {
            "aria-pressed": String(ctx.store.state.collapsed),
            text: "Collapsed", onClick: () => { ctx.store.set({collapsed: true}); document.getElementById("shell").dataset.collapsed = "true"; },
          }))))));

    /* -- program context (display only) -------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Program context", [
        c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:10px",
          text: "Filters the Target Explorer and Campaign screens to one program. This is a LOCAL STATE CHANGE: it affects what is displayed, and nothing else. It does not narrow or widen scope, and it is not an authorization of any kind."}),
        c.el("div", {style: "display:flex;gap:8px;align-items:center"},
          c.el("span", {class: "bbh-mono bbh-small", text: ctx.store.state.programId || "(none)"}),
          c.button("Clear", {small: true, onClick: () => {
            ctx.store.set({programId: null, programLabel: null});
            this.render(container, params, ctx);
          }})),
      ])));

    /* -- shortcuts ----------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Keyboard shortcuts", c.keyValue([
        ["/", "focus the global search"],
        ["Ctrl/Cmd + B", "collapse or expand the sidebar"],
        ["Esc", "close any dialog, drawer or menu"],
        ["Enter", "open the focused table row or run the search"],
      ]))));

    /* -- action model -------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "Action model (from the backend)"}),
        c.el("span", {class: "bbh-section-rule"}))));
    const actionHost = document.createElement("div");
    holder.append(actionHost);
    renderActionModel(actionHost);

    /* -- about --------------------------------------------------------- */
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("About this console", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "BugBounty-Hunter operator console. A stdlib loopback server presents a read-only API over the persisted research state; a vanilla ES-module SPA renders it. There is no build step, no bundled framework, no second transport and no client-side security logic."}),
        c.el("p", {class: "bbh-muted", style: "margin-top:8px",
          text: "Every security decision — scope, approval, authorization, budget, capability, semantic admissibility and Phase 31 gate — is made by the existing deterministic services behind the API. This screen displays their results; it never recomputes one."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"))))));
  },
};
