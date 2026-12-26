/**
 * views/common.js — helpers shared by every screen.
 *
 * `loadView` is the standard shape of a screen: show a skeleton, fetch the
 * route, hand the payload to a render function, or render the structured
 * refusal.  Screens never invent data to replace an error.
 */

import {get} from "../api.js";
import * as c from "../components.js";

export async function loadView(container, route, options = {}) {
  const {query = null, render} = options;
  container.innerHTML = "";
  container.append(c.pageHead(options.title, options.subtitle, options.actions || []));

  const holder = document.createElement("div");
  container.append(holder);
  holder.append(c.skeleton(6));

  try {
    const payload = await get(route, query);
    holder.innerHTML = "";
    return await render(payload, holder);
  } catch (err) {
    holder.innerHTML = "";
    holder.append(c.errorPanel(err, options.errorContext || null));
    return null;
  }
}

/** True when a list payload has zero rows (or is missing entirely). */
export function isEmpty(payload, key = "items") {
  const rows = payload?.[key];
  return !rows || !Array.isArray(rows) || rows.length === 0;
}

/** Coerce a backend list that may be missing into an array. */
export function rows(payload, key) {
  const value = payload?.[key];
  return Array.isArray(value) ? value : [];
}

/**
 * Render an honest empty state.  `strict: false` is reserved for the very few
 * places where an absent list is an expected configuration rather than a
 * missing-data condition.
 */
export function emptyList(holder, title, message, opts = {}) {
  holder.innerHTML = "";
  holder.append(c.empty(title, message, opts));
}

/** A sub-card row used across explorer screens. */
export function countRow(label, value, note = null) {
  return c.metric(label, value, note);
}

/** Standard footer declaring the view made no request and no authority. */
export function viewDeclaration(payload) {
  const rows = [];
  if (payload?.network_requests_made_by_this_view !== undefined) {
    rows.push(["network_requests_made_by_this_view", String(payload.network_requests_made_by_this_view)]);
  }
  if (payload?.authority_created_by_this_view !== undefined) {
    rows.push(["authority_created_by_this_view", String(payload.authority_created_by_this_view)]);
  }
  if (!rows.length) return null;
  return c.el("div", {class: "bbh-card", style: "margin-top:8px"},
    c.el("div", {class: "bbh-card-body"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "View declaration"}),
        c.el("span", {class: "bbh-section-rule"})),
      c.keyValue(rows)));
}

/** Render a drawer with the full JSON of a record, plus provenance. */
export function rawRecordDrawer(title, record, source = "DETERMINISTIC") {
  c.openDrawer(title, [
    c.provenanceRibbon(source),
    c.el("div", {class: "bbh-section-head"},
      c.el("span", {class: "bbh-section-title", text: "Persisted record"}),
      c.el("span", {class: "bbh-section-rule"})),
    c.codeBlock(JSON.stringify(record, null, 2)),
  ]);
}

/* ``propertiesCard`` lives in components.js now; re-exported here so callers
 * that import from either module keep working. */
export {propertiesCard} from "../components.js";
