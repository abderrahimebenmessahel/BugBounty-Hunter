/** views/graph.js — the full evidence graph screen. */

import {get} from "../api.js";
import * as c from "../components.js";

export default {
  title: "Evidence Graph",

  async render(container, params, ctx) {
    container.innerHTML = "";
    container.append(c.pageHead("Evidence Graph",
      "Entities and relationships derived from retained evidence. Drag to pan, scroll to zoom, click a node for its provenance, click the canvas to clear focus. The graph renders only relationships the backend derived — it invents no edge."));

    const holder = document.createElement("div");
    container.append(holder);
    holder.append(c.skeleton(5));

    let summaries, records;
    try {
      [summaries, records] = await Promise.all([
        get("/api/evidence/summaries"), get("/api/evidence/records"),
      ]);
    } catch (err) {
      holder.innerHTML = "";
      holder.append(c.errorPanel(err));
      return;
    }

    holder.innerHTML = "";

    /* -- build the graph client-side from persisted summaries ------------ *
     * The nodes and edges below are a projection of records already on disk.
     * No semantic is inferred and no relationship is created that the
     * summaries do not already contain.                                  */
    const nodes = [];
    const edges = [];
    const seen = new Set();

    const addNode = (id, label, type, record, provenance) => {
      if (seen.has(id)) return;
      seen.add(id);
      nodes.push({id, label, type, record, provenance: provenance || "DETERMINISTIC"});
    };

    for (const summary of summaries.summaries || []) {
      const id = summary.summary_id;
      addNode(id, `summary ${id.slice(0, 12)}`, "semantic", summary, "TRUSTED_EVIDENCE");
      for (const [key, value] of Object.entries(summary.counts || {})) {
        if (!value) continue;
        const childId = `count:${id}:${key}`;
        addNode(childId, `${key}: ${value}`, "observation", {key, value, summary_id: id}, "TRUSTED_EVIDENCE");
        edges.push({source: id, target: childId, kind: "derived", label: key});
      }
    }

    for (const record of records.records || []) {
      const id = record.evidence_result_id || record.fingerprint;
      addNode(id, record.asset_value || record.path || "record", "evidence", record, "TRUSTED_EVIDENCE");
      const programId = `program:${record.program_id}`;
      addNode(programId, `program ${record.program_id}`, "program", {program_id: record.program_id}, "DETERMINISTIC");
      edges.push({source: programId, target: id, kind: "proves", label: record.method || "GET"});
    }

    if (!nodes.length) {
      holder.append(c.empty("Graph has no nodes",
        "No retained summary or admitted record exists to draw. The graph is empty because the evidence stores are empty — no node was fabricated to make the canvas look populated."));
      return;
    }

    const searchHost = document.createElement("div");
    searchHost.style.marginBottom = "10px";
    holder.append(searchHost);
    searchHost.append(c.el("span", {class: "bbh-tiny bbh-muted", style: "margin-right:8px", text: "Focus"}));

    const wrap = document.createElement("div");
    wrap.className = "bbh-graph-wrap";
    holder.append(wrap);

    import("../graph.js").then((module) => module.renderGraph(wrap, {nodes, edges}, {
      searchHost,
      onSelect: (node) => c.openDrawer(`${node.type}: ${node.label}`, [
        c.propertiesCard("Node", node.record),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge(node.provenance)),
        c.el("div", {class: "bbh-prov"}, c.el("span",
          {text: node.provenance.startsWith("TRUSTED") || node.provenance === "DETERMINISTIC"
            ? "Derived from a persisted record."
            : "NON-AUTHORITATIVE — never an authorization fact."})),
      ]),
    }));

    holder.append(c.el("div", {style: "margin-top:16px"},
      c.card("Reading this graph", c.el("div", {class: "bbh-small"},
        c.el("p", {text: "Solid edges connect programs to the evidence retained for them; dashed edges connect summaries to their counts. Every node is labelled with its provenance. An edge here is a recorded relationship, never a permission."}),
        c.el("div", {class: "bbh-prov"}, c.provenanceBadge("TRUSTED_EVIDENCE"))))));
  },
};
