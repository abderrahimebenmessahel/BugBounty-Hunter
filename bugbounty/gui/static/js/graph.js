/**
 * graph.js — interactive SVG evidence graph.
 *
 * Pure SVG, no library.  Supports pan (drag), zoom (wheel), fit, focus on one
 * node, type filtering and click-through to a provenance drawer.
 *
 * The graph renders only what the backend sends; it derives no new edges.
 */

import * as c from "./components.js";

const TYPE_TONE = {
  evidence: "ok", target: "info", semantic: "trust", hypothesis: "trust",
  program: "info", campaign: "warn", requirement: "warn", entity: "neutral",
  relationship: "neutral", observation: "info",
};

export function renderGraph(host, graph, options = {}) {
  host.innerHTML = "";
  const nodes = (graph.nodes || []).map((node) => ({
    id: String(node.id ?? node.node_id ?? node.digest ?? node.value),
    label: node.label || node.title || node.value || node.id || "node",
    type: node.type || node.kind || "entity",
    provenance: node.provenance || "DETERMINISTIC",
    record: node,
  }));
  const edges = (graph.edges || graph.relationships || []).map((edge, index) => ({
    id: String(edge.id ?? `edge-${index}`),
    source: String(edge.source ?? edge.from ?? edge.source_id),
    target: String(edge.target ?? edge.to ?? edge.target_id),
    kind: edge.kind || edge.relation || edge.type || "related",
    label: edge.label || edge.relation || edge.kind || "",
    record: edge,
  }));

  if (!nodes.length) {
    host.className = "";
    host.innerHTML = "";
    host.append(c.empty("Graph is empty", "The backend returned no nodes. Nothing is drawn because nothing was derived."));
    return;
  }

  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Evidence graph");
  host.append(svg);

  const root = document.createElementNS("http://www.w3.org/2000/svg", "g");
  svg.append(root);

  /* -- deterministic layout: concentric rings by type, sorted by label --- */
  const byType = new Map();
  for (const node of nodes) {
    if (!byType.has(node.type)) byType.set(node.type, []);
    byType.get(node.type).push(node);
  }
  const types = [...byType.keys()].sort();
  const radiusStep = Math.min(150, Math.max(70, 520 / Math.max(1, types.length)));
  const cx = 0, cy = 0;
  for (let ring = 0; ring < types.length; ring++) {
    const group = byType.get(types[ring]).sort((a, b) => a.label.localeCompare(b.label));
    const radius = ring === 0 ? 0 : radiusStep * ring;
    group.forEach((node, index) => {
      const angle = group.length === 1 && ring === 0 ? 0 : (index / group.length) * Math.PI * 2;
      node.x = cx + Math.cos(angle) * radius;
      node.y = cy + Math.sin(angle) * radius;
    });
  }

  const nodeById = new Map(nodes.map((node) => [node.id, node]));

  /* -- filters --------------------------------------------------------- */
  const state = {types: new Set(types), focus: null, zoom: 1, panX: 0, panY: 0};

  const tools = document.createElement("div");
  tools.className = "bbh-graph-tools";
  host.append(tools);
  tools.append(c.button("Fit", {small: true, onClick: () => fit()}));
  tools.append(c.button("Reset", {small: true, onClick: () => { state.focus = null; state.types = new Set(types); fit(); rerender(); }}));

  const legend = document.createElement("div");
  legend.className = "bbh-graph-legend";
  host.append(legend);
  for (const type of types) {
    const line = document.createElement("span");
    line.innerHTML = `<i style="background:${toneFill(type)}"></i>${type} (${byType.get(type).length})`;
    line.style.cursor = "pointer";
    line.addEventListener("click", () => {
      if (state.types.has(type) && state.types.size > 1) state.types.delete(type);
      else state.types.add(type);
      rerender();
    });
    if (!state.types.has(type)) line.style.opacity = ".35";
    legend.append(line);
  }

  /* -- geometry -------------------------------------------------------- */
  let width = host.clientWidth || 900, height = host.clientHeight || 520;
  const apply = () => root.setAttribute("transform",
    `translate(${width / 2 + state.panX},${height / 2 + state.panY}) scale(${state.zoom})`);

  function fit() {
    const visible = nodes.filter((node) => state.types.has(node.type));
    if (!visible.length) { state.zoom = 1; state.panX = 0; state.panY = 0; apply(); return; }
    const xs = visible.map((node) => node.x), ys = visible.map((node) => node.y);
    const minX = Math.min(...xs), maxX = Math.max(...xs);
    const minY = Math.min(...ys), maxY = Math.max(...ys);
    const spanX = Math.max(40, maxX - minX), spanY = Math.max(40, maxY - minY);
    state.zoom = Math.min(2.2, Math.min((width - 90) / spanX, (height - 90) / spanY));
    state.panX = -(minX + maxX) / 2 * state.zoom;
    state.panY = -(minY + maxY) / 2 * state.zoom;
    apply();
  }

  /* -- drawing --------------------------------------------------------- */
  const edgeLayer = document.createElementNS("http://www.w3.org/2000/svg", "g");
  const nodeLayer = document.createElementNS("http://www.w3.org/2000/svg", "g");
  root.append(edgeLayer, nodeLayer);

  function toneFill(type) {
    const tone = TYPE_TONE[type] || "neutral";
    const map = {ok: "var(--ok)", warn: "var(--warn)", danger: "var(--danger)",
      info: "var(--info)", trust: "var(--trust)", neutral: "var(--neutral)"};
    return map[tone];
  }

  function rerender() {
    edgeLayer.innerHTML = "";
    nodeLayer.innerHTML = "";
    const visible = new Set(nodes.filter((node) => state.types.has(node.type)).map((node) => node.id));

    for (const edge of edges) {
      if (!visible.has(edge.source) || !visible.has(edge.target)) continue;
      const source = nodeById.get(edge.source), target = nodeById.get(edge.target);
      if (!source || !target) continue;
      const dimmed = state.focus && state.focus !== edge.source && state.focus !== edge.target;
      const path = document.createElementNS("http://www.w3.org/2000/svg", "line");
      path.setAttribute("x1", String(source.x)); path.setAttribute("y1", String(source.y));
      path.setAttribute("x2", String(target.x)); path.setAttribute("y2", String(target.y));
      path.setAttribute("class", "bbh-graph-edge");
      path.dataset.kind = edge.kind;
      if (dimmed) path.style.opacity = ".12";
      edgeLayer.append(path);
      if (edge.label && state.zoom > 0.6) {
        const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
        text.setAttribute("x", String((source.x + target.x) / 2));
        text.setAttribute("y", String((source.y + target.y) / 2));
        text.setAttribute("class", "bbh-graph-label");
        text.textContent = edge.label;
        if (dimmed) text.style.opacity = ".12";
        edgeLayer.append(text);
      }
    }

    for (const node of nodes) {
      if (!visible.has(node.id)) continue;
      const dimmed = state.focus && state.focus !== node.id;
      const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
      group.setAttribute("class", "bbh-graph-node");
      group.style.opacity = dimmed ? ".18" : "1";

      const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      circle.setAttribute("cx", String(node.x));
      circle.setAttribute("cy", String(node.y));
      circle.setAttribute("r", String(state.focus === node.id ? 9 : 6.5));
      circle.setAttribute("fill", toneFill(node.type));
      circle.setAttribute("fill-opacity", ".22");
      circle.setAttribute("stroke", toneFill(node.type));
      circle.setAttribute("stroke-width", "1.6");
      group.append(circle);

      if (state.zoom > 0.45) {
        const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
        text.setAttribute("x", String(node.x + 11));
        text.setAttribute("y", String(node.y + 3.5));
        text.setAttribute("class", "bbh-graph-label");
        text.textContent = c.truncate(node.label, 34);
        group.append(text);
      }

      group.addEventListener("click", (event) => {
        event.stopPropagation();
        state.focus = state.focus === node.id ? null : node.id;
        rerender();
        if (options.onSelect) options.onSelect(node);
        else c.openDrawer(`${node.type}: ${node.label}`, [
          c.propertiesCard("Node", node.record),
          c.el("div", {class: "bbh-prov"}, c.provenanceBadge(node.provenance)),
        ]);
      });
      const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
      title.textContent = `${node.type}: ${node.label}`;
      group.append(title);
      nodeLayer.append(group);
    }
  }

  /* -- pan & zoom ------------------------------------------------------ */
  let dragging = false, dragStart = null;
  svg.addEventListener("pointerdown", (event) => {
    dragging = true;
    dragStart = {x: event.clientX, y: event.clientY, panX: state.panX, panY: state.panY};
    svg.setPointerCapture(event.pointerId);
  });
  svg.addEventListener("pointermove", (event) => {
    if (!dragging) return;
    state.panX = dragStart.panX + (event.clientX - dragStart.x);
    state.panY = dragStart.panY + (event.clientY - dragStart.y);
    apply();
  });
  svg.addEventListener("pointerup", () => { dragging = false; });
  svg.addEventListener("click", (event) => {
    if (event.target === svg) { state.focus = null; rerender(); }
  });
  svg.addEventListener("wheel", (event) => {
    event.preventDefault();
    const factor = event.deltaY < 0 ? 1.12 : 1 / 1.12;
    state.zoom = Math.min(4, Math.max(0.2, state.zoom * factor));
    apply();
    rerender();
  }, {passive: false});

  const resize = () => {
    width = host.clientWidth || 900; height = host.clientHeight || 520;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.style.width = `${width}px`; svg.style.height = `${height}px`;
    fit(); rerender();
  };
  resize();
  window.addEventListener("resize", resize);

  /* -- search inside the graph ---------------------------------------- */
  if (options.searchHost) {
    const input = c.input("Filter nodes by label…", "", {attrs: {"aria-label": "Graph filter"}});
    input.addEventListener("input", () => {
      const value = input.value.trim().toLowerCase();
      if (!value) { state.focus = null; rerender(); return; }
      const match = nodes.find((node) => node.label.toLowerCase().includes(value));
      state.focus = match ? match.id : null;
      rerender();
    });
    options.searchHost.append(input);
  }

  rerender();
  return {fit, focus: (id) => { state.focus = id; rerender(); }};
}
