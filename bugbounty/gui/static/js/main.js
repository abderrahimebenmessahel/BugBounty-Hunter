/**
 * main.js — bootstrap: mounts the shell, wires navigation, search, theme,
 * connection indicator and the sidebar boundary counters.
 *
 * The shell fetches `/api/system/status` and `/api/boundaries` on boot and
 * refreshes them periodically.  Those two endpoints report the guard counters
 * (outbound sockets, authority created, credential references) so the operator
 * can see the boundary state at all times — the same numbers the security
 * tests assert.
 */

import {get} from "./api.js";
import {store} from "./store.js";
import {parseLocation, registerView, router, getView, href} from "./router.js";
import * as components from "./components.js";

/* -- sidebar sections (mirrors router.js ROUTES) ------------------------ */

const NAV = [
  {group: "Overview", items: [
    {view: "console", icon: "gauge", label: "Operator Console"},
    {view: "mission-control", icon: "gauge", label: "Mission Control", countKey: "campaigns"},
    {view: "timeline", icon: "clock", label: "Timeline"},
    {view: "search", icon: "search", label: "Search"},
  ]},
  {group: "Campaigns", items: [
    {view: "campaigns", icon: "campaign", label: "Campaigns", countKey: "campaign_count"},
    {view: "approval-center", icon: "check", label: "Approval Center", countKey: "pending_approvals"},
    {view: "authorization", icon: "key", label: "Authorization", countKey: "authorized_count"},
    {view: "replay", icon: "replay", label: "Time Machine"},
    {view: "audit", icon: "audit", label: "Audit Center"},
  ]},
  {group: "Research", items: [
    {view: "targets", icon: "target", label: "Target Explorer", countKey: "target_count"},
    {view: "evidence", icon: "evidence", label: "Evidence Explorer", countKey: "evidence_count"},
    {view: "graph", icon: "graph", label: "Evidence Graph"},
    {view: "semantics", icon: "science", label: "Semantic Surface", countKey: "vocabulary_count"},
    {view: "requirements", icon: "list", label: "Research Requirements", countKey: "requirement_count"},
    {view: "hypotheses", icon: "brain", label: "Hypotheses"},
    {view: "needs-evidence", icon: "inbox", label: "Needs More Evidence", countKey: "needs_evidence_count"},
    {view: "ai-reasoning", icon: "brain", label: "AI Reasoning"},
    {view: "workflows", icon: "layers", label: "Workflows", countKey: "workflow_count"},
  ]},
  {group: "Operations", items: [
    {view: "campaign-studio", icon: "rocket", label: "Campaign Studio"},
    {view: "readiness", icon: "shield", label: "Readiness"},
    {view: "capabilities", icon: "scale", label: "Capability Matrix"},
    {view: "sessions", icon: "server", label: "Sessions"},
    {view: "missions", icon: "pulse", label: "Missions"},
    {view: "snapshots", icon: "book", label: "Snapshots"},
    {view: "boundaries", icon: "shield", label: "Security Boundaries"},
  ]},
  {group: "System", items: [
    {view: "programs", icon: "book", label: "Programs & Scope", countKey: "program_count"},
    {view: "system", icon: "server", label: "System Status"},
    {view: "reports", icon: "book", label: "Reports", countKey: "report_count"},
    {view: "ledger", icon: "scale", label: "Request Ledger", countKey: "ledger_count"},
    {view: "hermes-operator", icon: "gauge", label: "Hermes Console"},
    {view: "orchestration", icon: "pulse", label: "Orchestration"},
    {view: "autonomous-run", icon: "pulse", label: "Autonomous Run"},
    {view: "settings", icon: "settings", label: "Settings"},
  ]},
];

/** A view is "active" when it or one of its detail screens is showing. */
const ACTIVE_FAMILIES = {
  console: ["console"],
  "campaign-studio": ["campaign-studio"],
  campaigns: ["campaigns", "campaign-detail"],
  targets: ["targets", "target-detail"],
  evidence: ["evidence", "link-set-detail", "summary-detail"],
  programs: ["programs", "program-detail"],
  workflows: ["workflows", "workflow-detail"],
};

function buildNav(counts) {
  const nav = document.getElementById("nav");
  nav.innerHTML = "";
  const current = parseLocation().view;

  for (const section of NAV) {
    const group = document.createElement("div");
    group.className = "bbh-nav-group";
    group.append(components.el("div", {class: "bbh-nav-label", text: section.group}));
    for (const item of section.items) {
      const count = counts ? counts[item.countKey] : null;
      const family = ACTIVE_FAMILIES[item.view] || [item.view];
      const active = family.includes(current);
      const btn = components.el("button", {
        class: "bbh-nav-item",
        "aria-current": active ? "page" : null,
        title: item.label,
        onClick: () => { router.go(item.view); closeNav(); },
      }, components.navIcon(item.icon),
         components.el("span", {class: "bbh-nav-text", text: item.label}),
         count !== undefined && count !== null
           ? components.el("span", {class: "bbh-nav-count", text: String(count)})
           : null);
      group.append(btn);
    }
    nav.append(group);
  }
}

/* -- shell state -------------------------------------------------------- */

function setCollapsed(collapsed) {
  store.set({collapsed});
  document.getElementById("shell").dataset.collapsed = String(collapsed);
}

function closeNav() {
  store.set({navOpen: false});
  document.getElementById("shell").dataset.navOpen = "false";
}

function openNav() {
  store.set({navOpen: true});
  document.getElementById("shell").dataset.navOpen = "true";
}

function renderCrumbs(crumbs) {
  const host = document.getElementById("crumbs");
  host.innerHTML = "";
  crumbs.forEach((crumb, index) => {
    if (index > 0) host.append(components.el("span", {class: "bbh-sep", text: "/"}));
    if (crumb.current || index === crumbs.length - 1) {
      host.append(components.el("span", {class: "bbh-current", text: crumb.label}));
    } else {
      host.append(components.el("button", {
        text: crumb.label,
        onClick: () => { if (window.history.length > 1) window.history.back(); },
      }));
    }
  });
}

/* -- boundary counters in the sidebar foot ------------------------------ */

function renderBoundaries(payload) {
  const guards = payload?.guards || payload?.guard_counters || {};
  const egress = guards.outbound_sockets_opened_by_gui ?? payload?.outbound_sockets ?? 0;
  const authority = guards.authority_created_by_gui ?? payload?.authority_created ?? 0;

  setBoundary("dot-network", "boundary-network", "egress", egress);
  setBoundary("dot-authority", "boundary-authority", "authority", authority);
}

function setBoundary(dotId, labelId, noun, value) {
  const dot = document.getElementById(dotId);
  dot.dataset.state = value === 0 ? "ok" : "danger";
  document.getElementById(labelId).textContent = `${noun} ${value}`;
}

function renderPhase31(status) {
  // The API serves the field as phase31_frozen (the boundaries and
  // system-status payloads); the earlier names never matched, so the
  // operator gate indicator read "unknown" regardless of the real
  // frozen-artifact state.
  const phase = status?.phase31_frozen || status?.phase31 || {};
  const frozen = phase.frozen === true || phase.status === "FROZEN";
  const dot = document.getElementById("dot-phase31");
  dot.dataset.state = frozen ? "ok" : "warn";
  document.getElementById("boundary-phase31").textContent =
    `phase31 ${frozen ? "FROZEN" : (phase.status || "unknown")}`;
}

function renderConnection(ok) {
  const dot = document.getElementById("dot-conn");
  dot.dataset.state = ok ? "ok" : "danger";
  document.getElementById("conn-label").textContent = ok ? "loopback" : "offline";
}

/* -- notifications ------------------------------------------------------ */

async function renderNotifications() {
  try {
    const data = await get("/api/notifications");
    const items = data.items || data.notifications || [];
    const unread = items.filter((item) => !item.acknowledged).length;
    const dot = document.getElementById("notif-dot");
    dot.style.display = unread > 0 ? "block" : "none";
    dot.title = `${unread} unread notification(s)`;
    if (unread > store.state.notifSeen) {
      components.toast(`${unread} unread item(s) in the Approval Center`, "warn");
      store.set({notifSeen: unread});
    }
    return items;
  } catch {
    renderConnection(false);
    return [];
  }
}

/* -- view registration -------------------------------------------------- */

const VIEW_MODULES = [
  "mission-control", "timeline", "search",
  "campaigns", "campaign-detail", "approval-center", "authorization",
  "replay", "audit",
  "targets", "target-detail", "evidence", "link-set-detail",
  "summary-detail", "graph", "semantics", "requirements", "hypotheses",
  "needs-evidence", "ai-reasoning", "workflows", "workflow-detail",
  "readiness", "capabilities", "sessions", "missions", "snapshots",
  "boundaries", "programs", "program-detail", "system", "settings",
  "reports", "ledger",
  "hermes-operator",
  "orchestration",
  "autonomous-run",
  "campaign-studio",
  "console",
  "not-found",
];

const pending = new Set(VIEW_MODULES);

function registerViews() {
  for (const name of VIEW_MODULES) {
    // One module per screen keeps the initial bundle small and each view
    // independently testable; the browser caches each file.
    import(`./views/${name}.js`)
      .then((module) => {
        // Views may export default OR a named export matching the view
        // name (orchestration.js does); the namespace object itself has
        // no render, so the named export must be preferred when present.
        registerView(name, module[name] || module.default || module);
        pending.delete(name);
      })
      .catch((error) => {
        pending.delete(name);
        console.error(`view ${name} failed to load`, error);
      });
  }
}

/** Wait until the current location's view module is registered. */
async function awaitView(name) {
  for (let attempt = 0; attempt < 100 && pending.has(name); attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return getView(name);
}

async function renderCurrent() {
  const loc = parseLocation();
  await awaitView(loc.view);
  await router.render(viewContainer, ctx);
}

/* -- shell wiring ------------------------------------------------------- */

function wireShell() {
  document.getElementById("nav-toggle").addEventListener("click", () => {
    if (window.innerWidth <= 900) {
      store.state.navOpen ? closeNav() : openNav();
    } else {
      setCollapsed(!store.state.collapsed);
    }
  });

  const search = document.getElementById("global-search");
  let searchTimer = null;
  const submit = () => {
    const value = search.value.trim();
    if (value) window.location.hash = `#/search?q=${encodeURIComponent(value)}`;
  };
  search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(submit, 280);
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "Enter") { event.preventDefault(); clearTimeout(searchTimer); submit(); }
    if (event.key === "Escape") { search.value = ""; search.blur(); }
  });

  document.getElementById("theme-btn").addEventListener("click", () => store.toggleTheme());
  document.getElementById("notif-btn").addEventListener("click", () => router.go("approval-center"));

  document.querySelector("[data-action='close-nav']")
    ?.addEventListener("click", closeNav);
  document.querySelector("[data-action='close-drawer']")
    ?.addEventListener("click", components.closeDrawer);
  document.getElementById("modal").addEventListener("click", (event) => {
    if (event.target.id === "modal") components.closeModal();
  });

  document.addEventListener("keydown", (event) => {
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
    if (event.key === "/" && !typing) {
      event.preventDefault();
      search.focus();
    }
    if (event.key === "Escape") {
      components.closeModal();
      components.closeDrawer();
    }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "b") {
      event.preventDefault();
      setCollapsed(!store.state.collapsed);
    }
  });

  window.addEventListener("hashchange", () => {
    renderCurrent();
    buildNav(ctx.counts);
  });

  // The context chip reflects the chosen program context (LOCAL UI state only;
  // it influences no security decision).
  const chip = document.getElementById("context-label");
  store.subscribe(() => {
    chip.textContent = store.state.programLabel || "no program context";
  });
  chip.textContent = store.state.programLabel || "no program context";

  if (window.innerWidth <= 900) closeNav();
  if (store.state.collapsed) setCollapsed(true);
}

/* -- boot --------------------------------------------------------------- */

const viewContainer = document.getElementById("view");
const ctx = {
  store,
  router,
  renderCrumbs,
  toast: components.toast,
  counts: {},
  system: null,
};

async function refreshStatus() {
  try {
    const status = await get("/api/system/status");
    renderConnection(true);
    ctx.counts = status.counts || {};
    ctx.system = status;
    buildNav(ctx.counts);
    renderPhase31(status);
    if (status.guards) renderBoundaries(status);
    const version = status.version || status.gui_version;
    if (version) {
      document.getElementById("brand-version").textContent = `v${version} · operator console`;
    }
    return status;
  } catch (err) {
    renderConnection(false);
    components.toast(err.short || "Backend unreachable", "danger", 6000);
    return null;
  }
}

async function refreshBoundaries() {
  try {
    renderBoundaries(await get("/api/boundaries"));
  } catch {
    renderConnection(false);
  }
}

async function main() {
  registerViews();
  wireShell();
  buildNav(null);

  await refreshStatus();
  await refreshBoundaries();
  await renderNotifications();
  await renderCurrent();

  // Periodic refresh keeps the shell counters honest; views fetch their own
  // data on navigation.
  setInterval(refreshStatus, 30000);
  setInterval(refreshBoundaries, 30000);
  setInterval(renderNotifications, 60000);
}

main().catch((err) => {
  console.error(err);
  viewContainer.innerHTML = "";
  viewContainer.append(components.errorPanel(err, "Boot failed"));
});

// Exposed for smoke tests run against the bundled static directory.
window.__bbh = {href, parseLocation, store, getView};
