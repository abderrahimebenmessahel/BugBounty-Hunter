/**
 * views/actions.js — the classified action catalogue.
 *
 * The single source of truth for what the operator is allowed to do from the
 * UI.  It is fetched from `GET /api/actions` — never hard-coded — so a new
 * backend action appears here without a frontend change, and an action the
 * backend does not declare can never be offered.
 *
 * `perform()` runs the §37 confirmation flow, then POSTs.  The confirmation
 * checklist is generated from the action's own declared consequences.
 */

import {get, post, ApiError} from "../api.js";
import * as c from "../components.js";

let catalogue = null;
let catalogueError = null;

/** Load (and cache in memory) the backend action model. */
export async function loadActions() {
  if (catalogue) return catalogue;
  try {
    const payload = await get("/api/actions");
    catalogue = payload;
    return payload;
  } catch (err) {
    catalogueError = err;
    throw err;
  }
}

/** Find one action by name, or null. */
export async function getAction(name) {
  const payload = await loadActions();
  const list = payload?.actions || [];
  return list.find((item) => item.action === name || item.name === name) || null;
}

/**
 * Run the full dangerous-action flow for one action:
 * confirmation modal → POST → toast → onDone.
 *
 * @param {string} name      action name, e.g. "receive_envelope"
 * @param {object} invocation per-invocation facts shown in the modal
 * @param {object} body       the POST body
 * @param {function} onDone   called with the backend payload on success
 */
export async function perform(name, invocation, body, onDone) {
  const action = await getAction(name);
  if (!action) {
    c.toast(`Action “${name}” is not declared by the backend`, "danger", 6000);
    return null;
  }

  const consequences = {
    consequences: [action.what_happens].filter(Boolean),
    will_not_happen: [action.what_does_not_happen].filter(Boolean),
  };

  c.confirmAction(
    {...action, ...consequences, label: action.label || action.action},
    invocation,
    async (acknowledged) => {
      try {
        const payload = await post("/api/actions", {action: name, ...body});
        const result = payload?.result || payload;
        if (result && (result.refused || result.status === "REFUSED")) {
          // A refused execution carries what would satisfy it (spec section
          // 14); show that instead of an internal gate name.
          const fix = result.refusal_detail ? ` — ${result.refusal_detail}` : "";
          c.toast(`Refused: ${result.reason_code || "GATE"}${fix}`, "danger", 7000);
        } else {
          c.toast(`${action.action} accepted by the backend`, "ok");
        }
        if (onDone) onDone(payload);
      } catch (err) {
        if (err instanceof ApiError) {
          c.toast(err.short, "danger", 7000);
        } else {
          c.toast("Action failed unexpectedly", "danger", 7000);
        }
      }
    },
  );
  return action;
}

/** Render the whole action model as a reference card (used by Settings). */
export async function renderActionModel(host) {
  try {
    const payload = await loadActions();
    const actions = payload?.actions || [];
    host.innerHTML = "";
    if (!actions.length) {
      host.append(c.empty("No actions declared",
        "The backend action model is empty, which means this interface has no mutation surface at all."));
      return;
    }
    host.append(c.el("div", {class: "bbh-grid", "data-cols": "2"},
      actions.map((action) => c.card(action.action, [
        c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px"},
          c.badge(action.classification, action.classification.includes("TARGET") ? "danger" : "warn"),
          c.el("span", {class: "bbh-tiny bbh-mono bbh-muted", text: action.method})),
        c.keyValue([
          ["Will happen", action.what_happens],
          ["Will not happen", action.what_does_not_happen, {break: true}],
        ]),
      ]))));
    if (payload.classifications) {
      host.append(c.el("div", {style: "margin-top:16px"},
        c.card("Classifications", c.el("div", {style: "display:flex;gap:8px;flex-wrap:wrap"},
          ...payload.classifications.map((cls) => c.badge(cls, cls.includes("TARGET") ? "danger" : "info"))))));
    }
  } catch (err) {
    host.innerHTML = "";
    host.append(c.errorPanel(err));
  }
}
