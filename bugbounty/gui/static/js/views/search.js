/** views/search.js — global search across programs, targets, evidence and campaigns. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";
import {locationQuery} from "../router.js";

const GROUPS = {
  programs: {label: "Programs", view: "program-detail", idKey: "program_id"},
  targets: {label: "Targets", view: "target-detail", idKey: "target_url"},
  campaigns: {label: "Campaigns", view: "campaign-detail", idKey: "campaign_id"},
  workflows: {label: "Workflows", view: "workflow-detail", idKey: "workflow_id"},
  missions: {label: "Missions", view: null, idKey: "mission_id"},
  evidence: {label: "Evidence", view: null, idKey: "evidence_result_id"},
  hypotheses: {label: "Hypotheses", view: null, idKey: "hypothesis_id"},
  requirements: {label: "Requirements", view: null, idKey: "requirement_id"},
};

const COLUMNS = {
  programs: [
    {key: "name", label: "Name"},
    {key: "platform", label: "Platform", mono: true},
    {key: "program_id", label: "Program id", mono: true},
  ],
  targets: [
    {key: "hostname", label: "Hostname", mono: true},
    {key: "program_name", label: "Program"},
    {key: "scope_status", label: "Scope", render: (row) => c.badge(row.scope_status, "ok")},
    {key: "authorization_status", label: "Authorization", render: (row) => c.badge(row.authorization_status, "warn")},
  ],
  campaigns: [
    {key: "campaign_id", label: "Campaign id", mono: true},
    {key: "state", label: "State", render: (row) => c.statusBadge(row.state)},
  ],
  workflows: [
    {key: "workflow_id", label: "Workflow id", mono: true},
    {key: "program_id", label: "Program", mono: true},
    {key: "state", label: "State", render: (row) => c.statusBadge(row.state)},
  ],
  missions: [
    {key: "mission_id", label: "Mission id", mono: true},
    {key: "program_id", label: "Program", mono: true},
    {key: "state", label: "State", render: (row) => c.statusBadge(row.state)},
  ],
  evidence: [
    {key: "asset_value", label: "Asset", mono: true},
    {key: "method", label: "Method", mono: true},
    {key: "provenance_classification", label: "Provenance", render: (row) => c.badge(row.provenance_classification)},
  ],
  hypotheses: [
    {key: "title", label: "Title"},
    {key: "category", label: "Category", mono: true},
    {key: "priority", label: "Priority", render: (row) => c.badge(row.priority)},
  ],
  requirements: [
    {key: "category", label: "Category", mono: true},
    {key: "status", label: "Status", render: (row) => c.badge(row.status)},
    {key: "description", label: "Description"},
  ],
};

export default {
  title: "Search",

  async render(container, params, ctx) {
    const query = locationQuery().get("q") || "";

    container.innerHTML = "";
    container.append(c.pageHead("Search",
      "Deterministic substring search over persisted records. The index is built on demand from the same stores every screen reads; no search result is a suggestion.",
      []));

    const toolbar = c.toolbar(
      c.input("Search programs, targets, evidence, campaigns…", query, {attrs: {"aria-label": "Search query"}}),
      c.button("Search", {onClick: () => run(toolbar.querySelector("input").value)}),
      c.button("Clear", {variant: "ghost", onClick: () => { window.location.hash = "#/search"; }}));
    container.append(toolbar);

    const holder = document.createElement("div");
    container.append(holder);

    const input = toolbar.querySelector("input");
    input.focus();
    input.setSelectionRange(input.value.length, input.value.length);
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") run(input.value);
    });

    async function run(term) {
      const value = (term || "").trim();
      holder.innerHTML = "";
      if (!value) {
        holder.append(c.empty("No query entered",
          "Enter a substring and press Enter. Every persisted record is searched: program names, target hostnames, evidence assets, campaign and mission ids."));
        return;
      }
      holder.append(c.skeleton(4));
      try {
        const payload = await get("/api/search", {q: value});
        holder.innerHTML = "";
        renderResults(holder, payload, value);
      } catch (err) {
        holder.innerHTML = "";
        holder.append(c.errorPanel(err));
      }
    }

    function renderResults(host, payload, value) {
      const groups = rows(payload, "groups");
      const total = groups.reduce((sum, group) => sum + (group.results?.length || 0), 0);
      host.append(c.el("div", {class: "bbh-small bbh-muted", style: "margin-bottom:12px",
        text: `${total} match(es) for “${value}” across ${groups.length} record type(s).`}));
      if (!total) {
        host.append(c.empty("No matches",
          `No persisted record contains “${value}”. The absence is real — no result was fabricated, and no partial match was promoted.`));
        return;
      }
      for (const group of groups) {
        const spec = GROUPS[group.type] || {label: group.type, view: null, idKey: "id"};
        const columns = COLUMNS[group.type] || Object.keys(group.results[0] || {id: ""}).slice(0, 3).map((key) => ({key, label: key, mono: true}));
        const card = c.card(`${spec.label} (${group.results.length})`,
          group.results.length
            ? c.table(columns, group.results, {
                onRowClick: (row) => {
                  const id = row[spec.idKey] || row.id || row.workflow_id || row.campaign_id;
                  if (spec.view && id) ctx.go ? ctx.go(spec.view, {[spec.idKey]: id}) : null;
                  else c.openDrawer(`${spec.label} record`, [
                    c.propertiesCard("Matched record", row),
                    c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC")),
                  ]);
                },
              })
            : c.el("div", {class: "bbh-small bbh-muted", text: "No matches in this record type."}));
        host.append(card);
      }
    }

    if (query) run(query);
    else holder.append(c.empty("No query entered",
      "Enter a substring and press Enter. Every persisted record is searched: program names, target hostnames, evidence assets, campaign and mission ids."));
  },
};
