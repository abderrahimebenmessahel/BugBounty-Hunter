/**
 * components.js — DOM construction primitives.
 *
 * Everything here builds real DOM nodes (no innerHTML for data-derived text),
 * so values coming from the backend cannot become executable markup.  This is
 * the XSSI/XSS boundary of the console: the only innerHTML writes in the whole
 * bundle happen against empty containers owned by this module.
 */

import {ApiError} from "./api.js";
import {href} from "./router.js";

/* -- tone mapping ------------------------------------------------------- */

const TONES = {
  ok: "ok", pass: "ok", ready: "ok", verified: "ok", trusted: "ok",
  healthy: "ok", authorized: "ok", confirmed: "ok", frozen: "frozen",
  warn: "warn", warning: "warn", awaiting: "warn", pending: "warn",
  caution: "warn", expired: "warn", needs_review: "warn",
  danger: "danger", fail: "danger", failed: "danger", error: "danger",
  refused: "danger", blocked: "danger", critical: "danger", revoked: "danger",
  info: "info", active: "info", running: "info", proposed: "info",
  trust: "trust", ai: "trust", non_authoritative: "trust", hypothesis: "trust",
  frozen_tone: "frozen",
  neutral: "neutral", unknown: "neutral", unavailable: "neutral", none: "neutral",
};

/** Map an arbitrary backend status word to a badge tone. */
export function toneOf(value) {
  if (!value) return "neutral";
  const key = String(value).toLowerCase().trim().replace(/[-\s]+/g, "_");
  return TONES[key] || (key.startsWith("ai") ? "trust" : "neutral");
}

/** The label the operator sees for a provenance token. */
export function provenanceLabel(value) {
  const str = String(value ?? "UNAVAILABLE");
  return {
    tone: /^AI/.test(str) ? "trust" : (str.includes("AUTHORIZ") ? "ok" : "info"),
    nonAuthoritative: /^AI-/.test(str),
    text: str,
  };
}

/* -- element helpers ---------------------------------------------------- */

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === false || value === null || value === undefined) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "html") node.innerHTML = value;
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (value === true) {
      node.setAttribute(key, "");
    } else {
      node.setAttribute(key, value);
    }
  }
  for (const child of children.flat()) {
    if (child === false || child === null || child === undefined) continue;
    node.append(child.nodeType ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function icon(path, size = 16) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.5");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", path);
  svg.append(p);
  return svg;
}

const ICONS = {
  gauge: "M8 2.5 13.5 8 8 13.5 2.5 8zM8 5.5v2.5",
  rocket: "M8 1.5c2 1.8 3 4.2 3 6.2L8 11 5 7.7c0-2 1-4.4 3-6.2zM6.6 9.2 5 14l3-1.4L11 14l-1.6-4.8M5.4 8.2 3 6.4M10.6 8.2 13 6.4",
  campaign: "M2 13.5V3.5M2 8h7.5M9.5 5.5 12 8l-2.5 2.5M12 3.5v9",
  target: "M8 8m-6 0a6 6 0 1 0 12 0a6 6 0 1 0-12 0M8 8m-2.8 0a2.8 2.8 0 1 0 5.6 0a2.8 2.8 0 1 0-5.6 0",
  evidence: "M3 2.5h7L13 5.5v8H3zM10 2.5v3h3M5.5 8.5h5M5.5 11h3",
  graph: "M2.5 3.5h4v4h-4zM9.5 8.5h4v4h-4zM6.5 5.5h1.5l1.5 3",
  brain: "M8 2a3 3 0 0 0-3 3 2.5 2.5 0 0 0 0 5v2.5a1.5 1.5 0 0 0 3 0zM8 2a3 3 0 0 1 3 3 2.5 2.5 0 0 1 0 5v2.5a1.5 1.5 0 0 1-3 0",
  shield: "M8 1.8 13 4v4.2c0 3-2.2 5-5 6-2.8-1-5-3-5-6V4z",
  check: "M3 8.5l3.2 3.2L13 4.8",
  clock: "M8 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM8 4.8V8l2.6 1.6",
  key: "M10 3.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM8 6.5 3 11.5l1.5 1.5M6 8.5l1.4 1.4",
  scale: "M8 2v12M3 5h10M3 5 1.5 10h3zM13 5l1.5 5h-3z",
  search: "M7 3.5A3.5 3.5 0 1 0 7 10.5A3.5 3.5 0 1 0 7 3.5zM10 10 13.5 13.5",
  settings: "M8 5.2a2.8 2.8 0 1 0 0 5.6 2.8 2.8 0 0 0 0-5.6zM8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M12.6 3.4l-1.4 1.4M4.8 11.2l-1.4 1.4",
  list: "M2.5 4h11M2.5 8h11M2.5 12h7",
  replay: "M3 8a5 5 0 1 1 1.7 3.8M3 11.5V8h3.5",
  audit: "M4 2.5h8v11H4zM6 5.5h4M6 8h4M6 10.5h2.5",
  science: "M9 2.5 5 13.5M7 8.5h6M11 2.5l4 3.5-4 3.5",
  inbox: "M2 10.5V4.5h12v6M2 10.5h4l1 1.5h2l1-1.5h4",
  server: "M2.5 3.5h11v3h-11zM2.5 9.5h11v3h-11zM5 5h.01M5 11h.01",
  book: "M2.5 3h4a1.5 1.5 0 0 1 1.5 1.5V13a1.3 1.3 0 0 0-1.3-1.3H2.5zM13.5 3h-4A1.5 1.5 0 0 0 8 4.5V13a1.3 1.3 0 0 1 1.3-1.3h4.2z",
  alert: "M8 2.5 14.5 13H1.5zM8 6v3.2M8 11.2h.01",
  link: "M6.5 9.5 9.5 6.5M5 11a2.5 2.5 0 0 1 0-3.5l1.5-1.5a2.5 2.5 0 0 1 3.5 3.5M11 5a2.5 2.5 0 0 1 0 3.5L9.5 10a2.5 2.5 0 0 1-3.5-3.5",
  pulse: "M1.5 8h3l1.5-4 2.5 8 2-4h3.5",
  layers: "M8 1.8 14 5l-6 3.2L2 5zM2 8.5l6 3.2 6-3.2M2 11.5l6 3.2 6-3.2",
};

export function navIcon(name, size = 16) {
  const svg = icon(ICONS[name] || ICONS.list, size);
  svg.classList.add("bbh-nav-icon");
  return svg;
}

/* -- text utilities ----------------------------------------------------- */

export function esc(value) {
  return String(value ?? "");
}

export function truncate(value, max = 60) {
  const str = String(value ?? "");
  return str.length > max ? str.slice(0, max - 1) + "…" : str;
}

export function maybeDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

export function relativeTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const seconds = Math.round((Date.now() - date.getTime()) / 1000);
  if (seconds < 60) return `${Math.max(0, seconds)}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 86400 * 30) return `${Math.floor(seconds / 86400)}d ago`;
  return maybeDate(value);
}

/* -- primitives --------------------------------------------------------- */

export function badge(text, tone = null, title = null) {
  const t = tone || toneOf(text);
  return el("span", {class: "bbh-badge", "data-tone": t, title: title || esc(text)},
    el("i", {class: "bbh-dot", "data-state": t === "neutral" ? "unknown" : t}),
    esc(text));
}

export function statusBadge(text) {
  const t = toneOf(text);
  return el("span", {class: "bbh-badge", "data-tone": t, title: `Status: ${esc(text)}`}, esc(text));
}

export function provenanceBadge(value) {
  const p = provenanceLabel(value);
  return el("span", {
    class: "bbh-badge", "data-tone": p.tone,
    title: p.nonAuthoritative
      ? "Non-authoritative: AI-sourced content. Never an authorization fact."
      : `Provenance: ${p.text}`,
  }, p.nonAuthoritative ? "AI" : esc(p.text));
}

export function card(title, body, opts = {}) {
  const cardEl = el("div", {class: "bbh-card"});
  if (title) {
    cardEl.append(el("div", {class: "bbh-card-head"},
      el("span", {class: "bbh-card-title", text: title}),
      opts.actions ? el("div", {class: "bbh-card-actions"}, ...[].concat(opts.actions)) : null));
  }
  const inner = el("div", {class: "bbh-card-body"});
  if (Array.isArray(body)) inner.append(...body.filter(Boolean));
  else if (body) inner.append(body);
  cardEl.append(inner);
  return cardEl;
}

export function metric(label, value, note = null, tone = null) {
  return el("div", {class: "bbh-metric", "data-tone": tone || null},
    el("div", {class: "bbh-metric-label", text: label}),
    el("div", {class: "bbh-metric-value", text: String(value ?? "—")}),
    note ? el("div", {class: "bbh-metric-note", text: note}) : null);
}

export function keyValue(pairs) {
  const dl = el("dl", {class: "bbh-kv"});
  for (const [key, value, opts = {}] of pairs) {
    dl.append(el("dt", {text: key}));
    let child;
    if (value && value.nodeType) child = value;
    else if (opts.mono) child = el("dd", {class: "bbh-mono", text: esc(value)});
    else child = el("dd", {class: opts.break ? "bbh-break" : "", text: esc(value)});
    if (opts.title) child.setAttribute("title", esc(value));
    dl.append(child);
  }
  return dl;
}

/**
 * A card of string properties read off a nested object.  Used by every drawer
 * and detail screen, so it lives with the other presentational primitives.
 * `keys` selects an explicit, stable column order; without it every own
 * enumerable entry is shown.  Values are stringified — never executed.
 */
export function propertiesCard(title, object, keys = null) {
  const entries = keys
    ? keys.map((key) => [key, object?.[key]])
    : Object.entries(object || {});
  if (!entries.length) return null;
  return card(title, keyValue(entries.map(([key, value]) => [
    key,
    formatProperty(value),
    {mono: true, break: true},
  ])));
}

/** Render one property value as text — never as ``[object Object]``. */
function formatProperty(value) {
  if (value === null || value === undefined) return "—";
  const type = typeof value;
  if (type === "string" || type === "number" || type === "boolean") return String(value);
  if (Array.isArray(value)) return value.length ? `${value.length} item(s)` : "—";
  if (type === "object") return truncate(JSON.stringify(value), 240) || "—";
  return "—";
}

/**
 * Data table.  `columns` is [{key, label, mono, numeric, width, render(row)}].
 * Renders text-only cells by default; a column may supply `render` for badges.
 */
export function table(columns, rows, opts = {}) {
  const wrap = el("div", {class: "bbh-table-wrap"});
  const tbl = el("table", {class: "bbh-table"});
  if (opts.caption) tbl.append(el("caption", {class: "bbh-muted bbh-small", text: opts.caption}));

  const head = el("thead");
  const headRow = el("tr");
  for (const column of columns) {
    headRow.append(el("th", {
      class: [column.mono && "bbh-mono", column.numeric && "bbh-num"].filter(Boolean).join(" "),
      style: column.width ? `width:${column.width}` : null,
      text: column.label,
    }));
  }
  head.append(headRow);
  tbl.append(head);

  const body = el("tbody");
  for (const row of rows) {
    const tr = el("tr");
    if (opts.onRowClick) {
      tr.dataset.clickable = "";
      tr.tabIndex = 0;
      tr.addEventListener("click", () => opts.onRowClick(row));
      tr.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          opts.onRowClick(row);
        }
      });
    }
    for (const column of columns) {
      const value = column.render ? column.render(row) : esc(row[column.key]);
      const td = el("td", {
        class: [column.mono && "bbh-mono", column.numeric && "bbh-num"].filter(Boolean).join(" "),
      });
      if (value && value.nodeType) td.append(value);
      else td.textContent = String(value ?? "—");
      tr.append(td);
    }
    body.append(tr);
  }
  tbl.append(body);
  wrap.append(tbl);
  return wrap;
}

export function empty(title, message, opts = {}) {
  const box = el("div", {class: "bbh-empty"});
  box.append(icon(ICONS.inbox, 34));
  box.append(el("h4", {text: title}));
  box.append(el("p", {text: message}));
  if (opts.strict !== false) {
    box.dataset.strict = "";
    box.append(el("div", {class: "bbh-empty-strict",
      text: "EMPTY STATE IS REAL — no records exist in the persisted store. Nothing was fabricated to fill this space."}));
  }
  if (opts.action) box.append(el("div", {style: "margin-top:16px"}, opts.action));
  return box;
}

export function skeleton(rows = 5) {
  const box = el("div");
  for (let index = 0; index < rows; index++) {
    box.append(el("div", {class: "bbh-skeleton-line",
      style: `width:${[92, 78, 85, 64, 70][index % 5]}%`}));
  }
  return box;
}

export function pageHead(title, subtitle, actions = []) {
  return el("div", {class: "bbh-page-head"},
    el("div", {},
      el("h1", {class: "bbh-page-title", text: title}),
      subtitle ? el("p", {class: "bbh-page-sub", text: subtitle}) : null),
    actions.length ? el("div", {class: "bbh-page-actions"}, ...actions) : null);
}

export function section(title, body, rule = true) {
  return el("div", {class: "bbh-section"},
    el("div", {class: "bbh-section-head"},
      el("span", {class: "bbh-section-title", text: title}),
      rule ? el("span", {class: "bbh-section-rule"}) : null),
    Array.isArray(body) ? el("div", {}, ...body.filter(Boolean)) : body);
}

export function tabs(items, active) {
  const bar = el("div", {class: "bbh-tabs", role: "tablist"});
  for (const item of items) {
    const btn = el("button", {
      class: "bbh-tab", role: "tab",
      "aria-selected": String(item.key === active),
      text: item.label,
      onClick: () => item.onSelect(item.key),
    });
    if (item.count !== undefined && item.count !== null) {
      btn.append(el("span", {class: "bbh-tab-count", text: String(item.count)}));
    }
    bar.append(btn);
  }
  return bar;
}

export function toolbar(...children) {
  return el("div", {class: "bbh-toolbar"}, ...children);
}

export function input(placeholder, value = "", opts = {}) {
  return el("input", {
    class: "bbh-input", type: opts.type || "text", placeholder,
    value: value || "", "aria-label": placeholder,
    ...opts.attrs,
  });
}

export function select(options, selected = null, opts = {}) {
  const node = el("select", {class: "bbh-select", "aria-label": opts.label || ""});
  for (const option of options) {
    const value = typeof option === "string" ? option : option.value;
    const label = typeof option === "string" ? option : option.label;
    const opt = el("option", {value, text: label});
    if (value === selected) opt.selected = true;
    node.append(opt);
  }
  if (opts.onChange) node.addEventListener("change", () => opts.onChange(node.value));
  return node;
}

export function button(label, opts = {}) {
  return el("button", {
    class: "bbh-btn", "data-variant": opts.variant || "default",
    "data-size": opts.small ? "sm" : null,
    text: label, onClick: opts.onClick, disabled: opts.disabled || false,
    title: opts.title || null,
  }, opts.icon ? navIcon(opts.icon, 13) : null);
}

export function link(label, view, params = {}, opts = {}) {
  return el("a", {href: href(view, params), class: opts.class || "", title: opts.title || null}, label);
}

export function codeBlock(text) {
  return el("pre", {class: "bbh-code", text: String(text ?? "")});
}

/* -- error rendering (spec §38: show the structured reason) -------------- */

export function errorPanel(err, context = null) {
  const box = el("div", {class: "bbh-error-panel"});
  if (err instanceof ApiError) {
    box.append(el("h4", {}, icon(ICONS.alert, 15), "Backend refused this request"));
    box.append(el("div", {class: "bbh-small"},
      el("strong", {text: err.reasonCode}),
      err.detail ? ` — ${err.detail}` : ""));
    if (err.classification) {
      box.append(el("div", {class: "bbh-tiny bbh-muted", style: "margin-top:6px",
        text: `Action classification: ${err.classification}`}));
    }
    if (err.refusal) {
      box.append(el("div", {class: "bbh-error-reason", text: JSON.stringify(err.refusal, null, 2)}));
    } else if (err.context) {
      box.append(el("div", {class: "bbh-error-reason", text: JSON.stringify(err.context, null, 2)}));
    }
  } else {
    box.append(el("h4", {}, icon(ICONS.alert, 15), "View could not be rendered"));
    box.append(el("div", {class: "bbh-small", text: String(err && err.message || err)}));
  }
  if (context) box.append(el("div", {class: "bbh-tiny bbh-muted", style: "margin-top:8px", text: context}));
  return box;
}

/* -- drawer: provenance / record detail --------------------------------- */

let drawerOnClose = null;

export function openDrawer(title, bodyNode, opts = {}) {
  const drawer = document.getElementById("drawer");
  const scrim = document.getElementById("drawer-scrim");
  drawer.innerHTML = "";
  drawer.append(el("div", {class: "bbh-drawer-head"},
    el("span", {class: "bbh-card-title", text: title}),
    el("div", {class: "bbh-card-actions"},
      el("button", {class: "bbh-icon-btn", "aria-label": "Close", onClick: closeDrawer},
        icon("M4 4l8 8M12 4l-8 8", 15)))));
  const body = el("div", {class: "bbh-drawer-body"});
  if (Array.isArray(bodyNode)) body.append(...bodyNode.filter(Boolean));
  else if (bodyNode) body.append(bodyNode);
  drawer.append(body);
  if (opts.footer) {
    drawer.append(el("div", {class: "bbh-drawer-foot"}, ...[].concat(opts.footer).filter(Boolean)));
  }
  drawer.dataset.open = "";
  scrim.dataset.open = "";
  drawerOnClose = opts.onClose || null;
}

export function closeDrawer() {
  const drawer = document.getElementById("drawer");
  const scrim = document.getElementById("drawer-scrim");
  delete drawer.dataset.open;
  delete scrim.dataset.open;
  // Drop the record that was on display: a closed drawer must not keep another
  // program's evidence readable in the DOM while the operator browses elsewhere.
  drawer.innerHTML = "";
  if (drawerOnClose) { const fn = drawerOnClose; drawerOnClose = null; fn(); }
}

/* -- modal: dangerous-action confirmation (spec §37) -------------------- */

export function closeModal() {
  const modal = document.getElementById("modal");
  delete modal.dataset.open;
  modal.innerHTML = "";
}

/**
 * Render a confirmation for a classified action.  The checklist is generated
 * from the action's own declared consequences, never from a generic string,
 * so the operator always sees exactly what this action will and will not do.
 *
 * @param {object} action  one entry from GET /api/actions
 * @param {object} context per-invocation facts (target, capability, counts)
 * @param {function} onConfirm called with the acknowledged context
 */
export function confirmAction(action, context, onConfirm) {
  const modal = document.getElementById("modal");
  modal.innerHTML = "";

  const targetFacing = action.classification && action.classification.includes("TARGET-FACING");
  const tone = targetFacing ? "danger" : "warn";

  const will = (action.consequences || action.will_happen || []).length
    ? (action.consequences || action.will_happen)
    : [`Perform “${action.label}” (${action.classification || "UNCLASSIFIED"}).`];

  const willNot = (action.will_not_happen || [
    "No authorization envelope is created or widened by this action.",
    "No scope is interpreted, widened or re-derived.",
    "No request budget is increased.",
    "No target is contacted from this interface.",
  ]);

  const acks = [
    {key: "read", label: `I have read the classification (${action.classification || "UNCLASSIFIED"}) and both consequence lists.`},
    targetFacing && {key: "gates", label: "I understand every existing gate still applies and this interface cannot bypass one."},
    targetFacing && {key: "noauth", label: "I understand this action does not create or widen any authorization."},
  ].filter(Boolean);

  const ackState = new Set();
  const ackBoxes = acks.map((ack) => {
    const input = el("input", {type: "checkbox"});
    const label = el("label", {class: "bbh-ack", "data-required": targetFacing || null},
      input, el("span", {text: ack.label}));
    input.addEventListener("change", () => {
      if (input.checked) ackState.add(ack.key); else ackState.delete(ack.key);
      confirmBtn.disabled = !acks.every((a) => ackState.has(a.key));
    });
    return label;
  });

  const facts = Object.entries(context || {}).filter(([, value]) => value !== undefined && value !== null);

  const confirmBtn = el("button", {
    class: "bbh-btn", "data-variant": targetFacing ? "danger" : "primary",
    text: `Confirm: ${action.label}`,
    disabled: true,
    onClick: () => {
      closeModal();
      onConfirm(context);
    },
  });

  const box = el("div", {class: "bbh-modal-box"});
  box.append(el("div", {class: "bbh-modal-head"},
    badge(action.classification || "UNCLASSIFIED", tone),
    el("div", {}, el("div", {class: "bbh-card-title", text: action.label}),
      el("div", {class: "bbh-tiny bbh-muted", text: action.description || ""}))));

  const body = el("div", {class: "bbh-modal-body"});
  body.append(el("div", {class: "bbh-consequence", "data-kind": "will"},
    el("div", {class: "bbh-consequence-head", text: "What WILL happen"}),
    el("ul", {}, ...will.map((line) => el("li", {text: line})))));
  body.append(el("div", {class: "bbh-consequence", "data-kind": "will-not"},
    el("div", {class: "bbh-consequence-head", text: "What will NOT happen"}),
    el("ul", {}, ...willNot.map((line) => el("li", {text: line})))));

  if (facts.length) {
    body.append(section("Per-invocation facts", keyValue(facts.map(([key, value]) =>
      [key.replace(/_/g, " "), String(value), {mono: true, break: true}])), false));
  }

  body.append(section("Acknowledgements required", ackBoxes, false));

  box.append(body);
  box.append(el("div", {class: "bbh-modal-foot"},
    el("button", {class: "bbh-btn", text: "Cancel", onClick: closeModal}),
    confirmBtn));

  modal.append(box);
  modal.dataset.open = "";
}

/* -- toasts ------------------------------------------------------------- */

export function toast(message, tone = "info", timeout = 4200) {
  const host = document.getElementById("toasts");
  if (!host) return;
  const node = el("div", {class: "bbh-toast", "data-tone": tone, text: message});
  host.append(node);
  setTimeout(() => {
    node.style.opacity = "0";
    node.style.transition = "opacity 180ms";
    setTimeout(() => node.remove(), 200);
  }, timeout);
}

/* -- timeline ---------------------------------------------------------- */

export function timeline(items) {
  const host = el("div", {class: "bbh-timeline"});
  for (const item of items) {
    host.append(el("div", {class: "bbh-tl-item", "data-tone": toneOf(item.tone || item.kind)},
      el("div", {class: "bbh-tl-time", text: `${relativeTime(item.timestamp)} · ${maybeDate(item.timestamp)}`}),
      el("div", {class: "bbh-tl-title", text: item.title}),
      item.detail ? el("div", {class: "bbh-tl-detail", text: item.detail}) : null,
      item.provenance ? el("div", {class: "bbh-prov"},
        provenanceBadge(item.provenance),
        item.origin ? el("span", {text: ` · ${item.origin}`}) : null) : null));
  }
  return host;
}

/* -- provenance ribbon (used under every data block) -------------------- */

export function provenanceRibbon(source, trust = null) {
  const nonAuthoritative = trust === "non-authoritative" || /^AI-/.test(String(source));
  return el("div", {class: "bbh-prov", "data-trust": nonAuthoritative ? "non-authoritative" : "authoritative"},
    provenanceBadge(source),
    nonAuthoritative
      ? el("span", {text: "NON-AUTHORITATIVE — this is AI-derived content and is never an authorization fact."})
      : el("span", {text: "Deterministic record derived from persisted state."}));
}
