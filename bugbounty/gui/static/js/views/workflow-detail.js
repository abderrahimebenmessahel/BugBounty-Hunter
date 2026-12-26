/** views/workflow-detail.js — one research workflow. */

import {get} from "../api.js";
import * as c from "../components.js";
import {rows} from "./common.js";

export default {
  title: "Workflow",

  async render(container, params, ctx) {
    const workflowId = params.workflowId;

    container.innerHTML = "";
    container.append(c.pageHead(`Workflow ${c.truncate(workflowId, 26)}`,
      "A persisted research workflow: its program, state, tasks, evidence results and assessments. Reading this screen changes nothing.",
      [c.button("Back to workflows", {variant: "ghost", onClick: () => ctx.router.go("workflows")})]));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let payload;
    try {
      payload = await get(`/api/workflows/${workflowId}`);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";

    holder.append(c.el("div", {class: "bbh-grid", "data-cols": "4"},
      c.metric("State", payload.state || "—", "workflow state", "accent"),
      c.metric("Tasks", (payload.tasks || []).length, "research tasks"),
      c.metric("Evidence results", (payload.evidence_results || []).length, "retained results"),
      c.metric("Assessments", (payload.assessments || []).length, "vulnerability assessments")));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Workflow record", c.keyValue([
        ["workflow_id", payload.workflow_id, {mono: true, break: true}],
        ["program_id", payload.program_id, {mono: true}],
        ["program_name", payload.program?.name || "—"],
        ["platform", payload.program?.platform || "—"],
        ["state", payload.state],
        ["created_at", c.maybeDate(payload.created_at)],
        ["updated_at", c.maybeDate(payload.updated_at)],
      ]))));

    /* -- hypotheses ---------------------------------------------------- */
    const hypotheses = rows(payload, "hypotheses");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Hypotheses", hypotheses.length
        ? c.table(
          [
            {key: "title", label: "Hypothesis"},
            {key: "priority", label: "Priority", render: (row) => c.badge(row.priority, row.priority === "high" ? "danger" : "warn")},
            {key: "confidence", label: "Confidence", numeric: true},
          ],
          hypotheses,
          {onRowClick: (row) => c.openDrawer(row.title, [
            c.propertiesCard("Hypothesis", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("AI-PROPOSED"),
              c.el("span", {text: " · NON-AUTHORITATIVE"})),
          ])})
        : c.empty("No hypotheses", "This workflow holds no AI-proposed hypothesis."))));

    /* -- tasks --------------------------------------------------------- */
    const tasks = rows(payload, "tasks");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Research tasks", tasks.length
        ? c.table(
          [
            {key: "task_id", label: "Task id", mono: true},
            {key: "kind", label: "Kind", mono: true},
            {key: "status", label: "Status", render: (row) => c.statusBadge(row.status || row.state)},
            {key: "target_url", label: "Target", mono: true, render: (row) =>
              c.el("span", {class: "bbh-ellipsis", title: row.target_url || "", text: row.target_url || "—"})},
          ],
          tasks,
          {onRowClick: (row) => c.openDrawer(`Task ${row.task_id}`, [
            c.propertiesCard("Task", row),
            c.el("div", {class: "bbh-prov"}, c.provenanceBadge("DETERMINISTIC"),
              c.el("span", {text: " · approval state is a fact about the record, not a decision this screen makes"})),
          ])})
        : c.empty("No tasks", "This workflow holds no research task."))));

    /* -- evidence results ---------------------------------------------- */
    const evidence = rows(payload, "evidence_results");
    holder.append(c.el("div", {style: "margin-top:16px"},
      c.section("Evidence results", evidence.length
        ? c.table(
          [
            {key: "result_id", label: "Result id", mono: true},
            {key: "status", label: "Status", render: (row) => c.statusBadge(row.status)},
          ],
          evidence)
        : c.empty("No evidence results", "This workflow retained no evidence result."))));

    /* -- scope, if carried --------------------------------------------- */
    if (payload.program?.scope) {
      const scope = payload.program.scope;
      holder.append(c.el("div", {style: "margin-top:16px"},
        c.card("Program scope (as persisted)", c.el("div", {class: "bbh-grid", "data-cols": "3"},
          c.metric("In scope", (scope.in_scope || []).length, "assets declared in scope"),
          c.metric("Out of scope", (scope.out_of_scope || scope.excluded || []).length, "assets excluded", "warn"),
          c.metric("Asset types", new Set((scope.in_scope || []).map((asset) => asset.asset_type)).size, "distinct types")))));
    }

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.el("div", {class: "bbh-section-head"},
        c.el("span", {class: "bbh-section-title", text: "Persisted record"}),
        c.el("span", {class: "bbh-section-rule"})),
      c.codeBlock(JSON.stringify(payload, null, 2))));
  },
};
