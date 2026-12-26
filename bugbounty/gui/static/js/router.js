/**
 * router.js — hash router, view registry and breadcrumbs.
 *
 * The router is deliberately dumb: it maps a location to a view module and
 * hands that module parsed params.  It performs no security decision and no
 * data mutation.  Views fetch their own data through api.js.
 *
 * Each route carries an explicit path template (`#/campaigns/:campaignId`)
 * so href() never has to reverse-engineer a regex.
 */

import {ApiError} from "./api.js";

/**
 * @typedef {Object} Route
 * @property {RegExp} pattern   matches the location path (query stripped)
 * @property {string} view      registered view name
 * @property {string} crumb     breadcrumb label
 * @property {string} [param]   name of the first path parameter
 * @property {string} [param2]  name of the second path parameter
 * @property {string} template  href template, e.g. "#/campaigns/:campaignId"
 * @property {string} section   sidebar group for breadcrumbs
 */

export const ROUTES = [
  // -- overview --
  {pattern: /^\/?$/,                          view: "mission-control", crumb: "Mission Control", template: "#/", section: "Overview"},
  {pattern: /^\/console\/?$/,                 view: "console", crumb: "Operator Console", template: "#/console", section: "Overview"},
  {pattern: /^\/timeline\/?$/,                view: "timeline",        crumb: "Timeline",        template: "#/timeline", section: "Overview"},
  {pattern: /^\/search\/?$/,                  view: "search",          crumb: "Search",          template: "#/search", section: "Overview"},
  // -- the campaign studio (the operator workflow) --
  {pattern: /^\/studio\/campaign\/([^/]+)\/?$/, view: "campaign-studio", crumb: "Campaign Studio", param: "campaignId", template: "#/studio/campaign/:campaignId", section: "Operations"},
  {pattern: /^\/studio\/?$/,                   view: "campaign-studio", crumb: "Campaign Studio", template: "#/studio", section: "Operations"},
  {pattern: /^\/studio\/([^/]+)\/?$/,          view: "campaign-studio", crumb: "Campaign Studio", param: "programId", template: "#/studio/:programId", section: "Operations"},
  {pattern: /^\/studio\/([^/]+)\/([^/]+)\/?$/, view: "campaign-studio", crumb: "Campaign Studio", param: "programId", param2: "slug", template: "#/studio/:programId/:slug", section: "Operations"},
  // -- campaigns --
  {pattern: /^\/campaigns\/?$/,               view: "campaigns",       crumb: "Campaigns",       template: "#/campaigns", section: "Campaigns"},
  {pattern: /^\/campaigns\/([^/]+)\/?$/,      view: "campaign-detail", crumb: "Campaign", param: "campaignId", template: "#/campaigns/:campaignId", section: "Campaigns"},
  {pattern: /^\/approval-center\/?$/,         view: "approval-center", crumb: "Approval Center", template: "#/approval-center", section: "Campaigns"},
  {pattern: /^\/authorization\/?$/,           view: "authorization",   crumb: "Authorization",   template: "#/authorization", section: "Campaigns"},
  {pattern: /^\/replay\/?$/,                  view: "replay",          crumb: "Time Machine",    template: "#/replay", section: "Campaigns"},
  {pattern: /^\/audit\/?$/,                   view: "audit",           crumb: "Audit Center",    template: "#/audit", section: "Campaigns"},
  // -- research --
  {pattern: /^\/targets\/?$/,                 view: "targets",         crumb: "Target Explorer", template: "#/targets", section: "Research"},
  {pattern: /^\/targets\/([^/]+)\/?$/,        view: "target-detail",   crumb: "Target",  param: "targetKey", template: "#/targets/:targetKey", section: "Research"},
  {pattern: /^\/evidence\/?$/,                view: "evidence",        crumb: "Evidence Explorer", template: "#/evidence", section: "Research"},
  {pattern: /^\/evidence\/link-sets\/([^/]+)\/?$/, view: "link-set-detail", crumb: "Link Set", param: "digest", template: "#/evidence/link-sets/:digest", section: "Research"},
  {pattern: /^\/evidence\/summaries\/([^/]+)\/?$/, view: "summary-detail", crumb: "Summary",  param: "summaryId", template: "#/evidence/summaries/:summaryId", section: "Research"},
  {pattern: /^\/graph\/?$/,                   view: "graph",           crumb: "Evidence Graph",  template: "#/graph", section: "Research"},
  {pattern: /^\/semantics\/?$/,               view: "semantics",       crumb: "Semantic Surface", template: "#/semantics", section: "Research"},
  {pattern: /^\/requirements\/?$/,            view: "requirements",    crumb: "Research Requirements", template: "#/requirements", section: "Research"},
  {pattern: /^\/hypotheses\/?$/,              view: "hypotheses",      crumb: "Hypotheses",      template: "#/hypotheses", section: "Research"},
  {pattern: /^\/needs-evidence\/?$/,          view: "needs-evidence",  crumb: "Needs More Evidence", template: "#/needs-evidence", section: "Research"},
  {pattern: /^\/ai-reasoning\/?$/,            view: "ai-reasoning",    crumb: "AI Reasoning",    template: "#/ai-reasoning", section: "Research"},
  {pattern: /^\/workflows\/?$/,               view: "workflows",       crumb: "Workflows",       template: "#/workflows", section: "Research"},
  {pattern: /^\/workflows\/([^/]+)\/?$/,      view: "workflow-detail", crumb: "Workflow", param: "workflowId", template: "#/workflows/:workflowId", section: "Research"},
  // -- operations --
  {pattern: /^\/readiness\/?$/,               view: "readiness",       crumb: "Readiness",       template: "#/readiness", section: "Operations"},
  {pattern: /^\/capabilities\/?$/,            view: "capabilities",    crumb: "Capability Matrix", template: "#/capabilities", section: "Operations"},
  {pattern: /^\/sessions\/?$/,                view: "sessions",        crumb: "Sessions",        template: "#/sessions", section: "Operations"},
  {pattern: /^\/missions\/?$/,                view: "missions",        crumb: "Missions",        template: "#/missions", section: "Operations"},
  {pattern: /^\/snapshots\/?$/,               view: "snapshots",       crumb: "Snapshots",       template: "#/snapshots", section: "Operations"},
  {pattern: /^\/boundaries\/?$/,              view: "boundaries",      crumb: "Security Boundaries", template: "#/boundaries", section: "Operations"},
  // -- system --
  {pattern: /^\/programs\/?$/,                view: "programs",        crumb: "Programs & Scope", template: "#/programs", section: "System"},
  {pattern: /^\/programs\/([^/]+)\/?$/,       view: "program-detail",  crumb: "Program", param: "programId", template: "#/programs/:programId", section: "System"},
  {pattern: /^\/system\/?$/,                  view: "system",          crumb: "System Status",   template: "#/system", section: "System"},
  {pattern: /^\/reports\/?$/,                 view: "reports",         crumb: "Reports",         template: "#/reports", section: "System"},
  {pattern: /^\/ledger\/?$/,                  view: "ledger",          crumb: "Request Ledger",  template: "#/ledger", section: "System"},
  {pattern: /^\/hermes\/?$/,                  view: "hermes-operator", crumb: "Hermes Console",  template: "#/hermes", section: "System"},
  {pattern: /^\/orchestration\/?$/,           view: "orchestration",   crumb: "Orchestration",    template: "#/orchestration", section: "System"},
  {pattern: /^\/run\/?$/,                    view: "autonomous-run",  crumb: "Autonomous Run",   template: "#/run", section: "System"},
  {pattern: /^\/settings\/?$/,                view: "settings",        crumb: "Settings",        template: "#/settings", section: "System"},
];

const viewRegistry = new Map();

/** Register a view module: {title, render(container, params, ctx)}. */
export function registerView(name, module) {
  viewRegistry.set(name, module);
}

export function getView(name) {
  return viewRegistry.get(name);
}

/** Split `#/path?query` into its two parts. */
function splitHash(hash) {
  const raw = (hash || "").replace(/^#/, "");
  const index = raw.indexOf("?");
  return index === -1 ? {path: raw, query: raw} : {path: raw.slice(0, index), query: raw.slice(index + 1)};
}

/** Parse `location.hash` into {view, params, query, crumb, section, path}. */
export function parseLocation(hash = window.location.hash) {
  const {path, query} = splitHash(hash);
  for (const route of ROUTES) {
    const match = path.match(route.pattern);
    if (!match) continue;
    const params = {};
    if (route.param) params[route.param] = decodeURIComponent(match[1]);
    if (route.param2) params[route.param2] = decodeURIComponent(match[2] ?? "");
    return {view: route.view, params, query, crumb: route.crumb,
            section: route.section, path, template: route.template};
  }
  return {view: "not-found", params: {path}, query, crumb: "Not Found",
          section: "Overview", path, template: "#/"};
}

/** Read the query string of the current location as a Map. */
export function locationQuery(hash = window.location.hash) {
  const {query} = splitHash(hash);
  return new URLSearchParams(query);
}

/** Build a hash href for a view name with params. */
export function href(view, params = {}) {
  for (const route of ROUTES) {
    if (route.view !== view) continue;
    if (!route.param) return route.template;
    return route.template.replace(/:(\w+)/g, (_, name) =>
      encodeURIComponent(params[name] ?? ""));
  }
  return `#/${view}`;
}

export const router = {
  current: null,

  /** Navigate by view name + params. */
  go(view, params = {}) {
    window.location.hash = href(view, params);
  },

  /** Render the current location into `container`. */
  async render(container, ctx) {
    const loc = parseLocation();
    this.current = loc;
    const module = getView(loc.view) || getView("not-found");
    ctx.crumbs = buildCrumbs(loc);
    ctx.renderCrumbs(ctx.crumbs);
    container.innerHTML = "";
    try {
      await module.render(container, loc.params, ctx);
    } catch (err) {
      container.innerHTML = "";
      container.append(errorPanel(err));
    }
    const region = document.getElementById("scroll-region");
    if (region) region.scrollTo({top: 0, behavior: "auto"});
  },
};

/** Breadcrumbs: section → view → entity id. */
function buildCrumbs(loc) {
  const crumbs = [{label: loc.section}];
  if (loc.view === "mission-control" || loc.view === "not-found") {
    crumbs[0].current = true;
    return crumbs;
  }
  const id = Object.values(loc.params)[0];
  crumbs.push({label: id ? `${loc.crumb}: ${shorten(id)}` : loc.crumb, current: true});
  return crumbs;
}

function shorten(value, max = 28) {
  const str = String(value ?? "");
  return str.length > max ? str.slice(0, max - 1) + "…" : str;
}

/** Structured failure panel for an exception raised mid-render. */
function errorPanel(err) {
  const box = document.createElement("div");
  box.className = "bbh-error-panel";
  const title = document.createElement("h4");
  title.textContent = err instanceof ApiError ? "Backend refused this request" : "View failed to render";
  const detail = document.createElement("div");
  detail.className = "bbh-small";
  detail.textContent = err instanceof ApiError
    ? `${err.reasonCode} — ${err.detail}`
    : String(err && err.message || err);
  box.append(title, detail);
  if (err instanceof ApiError && err.classification) {
    const cls = document.createElement("div");
    cls.className = "bbh-tiny bbh-muted";
    cls.style.marginTop = "6px";
    cls.textContent = `Action classification: ${err.classification}`;
    box.append(cls);
  }
  return box;
}
