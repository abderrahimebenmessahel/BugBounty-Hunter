/** views/workflows.js — research workflow list. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Workflows",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Workflows",
      "Persisted research workflows: one per ingested program session, holding hypotheses, tasks, evidence results and assessments. A workflow is a research record, not a campaign and not an authorization.",
      [c.button("Refresh", {onClick: () => this.render(container, params, ctx), icon: "replay", small: true})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(6));

    let payload;
    try {
      payload = await get("/api/workflows");
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    const workflows = rows(payload, "workflows");
    holder.innerHTML = "";

    if (!workflows.length) {
      holder.append(c.empty("No workflows persisted",
        "No research workflow exists in data/workflows. Workflows are created by ingestion; none was fabricated for this screen.",
        {action: c.button("Open programs", {onClick: () => { window.location.hash = "#/programs"; }})}));
      return;
    }

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("Workflows", payload.count ?? workflows.length, "persisted under data/workflows"),
      c.metric("States", new Set(workflows.map((row) => row.state)).size, "distinct workflow states"),
      c.metric("With hypotheses", workflows.filter((row) => row.hypothesis_count > 0).length, "holding at least one hypothesis", "accent"),
      c.metric("With assessments", workflows.filter((row) => row.assessment_count > 0).length, "holding at least one assessment", "accent")));

    const states = [...new Set(workflows.map((row) => row.state))].sort();
    holder.append(c.toolbar(
      c.el("label", {class: "bbh-tiny bbh-muted", text: "State"}),
      c.select([{value: "", label: "All states"}, ...states.map((state) => ({value: state, label: state}))],
        "", {label: "State filter", onChange: (value) => rerender(value)}),
      c.el("span", {class: "bbh-tiny bbh-muted", id: "wf-count"})));

    const listHost = document.createElement("div");
    holder.append(listHost);

    function rerender(filter = "") {
      listHost.innerHTML = "";
      const visible = filter ? workflows.filter((row) => row.state === filter) : workflows;
      const counter = document.getElementById("wf-count");
      if (counter) counter.textContent = `${visible.length} shown`;
      if (!visible.length) {
        listHost.append(c.empty("No workflows match", "No workflow has the selected state."));
        return;
      }
      listHost.append(c.table(
        [
          {key: "workflow_id", label: "Workflow id", mono: true, render: (row) =>
            c.link(c.truncate(row.workflow_id, 22), "workflow-detail", {workflowId: row.workflow_id})},
          {key: "program_id", label: "Program", mono: true},
          {key: "state", label: "State", render: (row) => c.statusBadge(row.state)},
          {key: "hypothesis_count", label: "Hyp.", numeric: true},
          {key: "task_count", label: "Tasks", numeric: true},
          {key: "evidence_result_count", label: "Evidence", numeric: true},
          {key: "assessment_count", label: "Assess.", numeric: true},
        ],
        visible,
        {onRowClick: (row) => ctx.router.go("workflow-detail", {workflowId: row.workflow_id})}));
    }
    rerender();
  },
};
