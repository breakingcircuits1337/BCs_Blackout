/* Local interactive relationship explorer. No network or third-party libraries. */
(function () {
    "use strict";
    const LIMIT = 60;
    const reviewedKinds = new Set(["parent_of", "affiliate_of", "data_provider_to"]);

    function indexGraph(graph) {
        const nodes = new Map(graph.nodes.map(n => [n.id, n]));
        const adjacent = new Map(Array.from(nodes.keys(), id => [id, []]));
        for (const e of graph.edges) {
            if (!nodes.has(e.from) || !nodes.has(e.to) || e.from === e.to) continue;
            adjacent.get(e.from).push(e);
            adjacent.get(e.to).push(e);
        }
        return {nodes, adjacent, edges: graph.edges};
    }

    function search(index, query, kind = "all") {
        const q = query.trim().toLowerCase();
        return Array.from(index.nodes.values()).filter(n =>
            (kind === "all" || n.kind === kind) &&
            (n.label.toLowerCase().includes(q) || n.id.toLowerCase().includes(q)))
            .sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
    }

    function neighborhood(index, root, hops = 1, kind = "all", confidence = "all", cap = LIMIT) {
        if (!index.nodes.has(root)) return {nodes: [], edges: [], truncated: false};
        const allowed = e => (kind === "all" || (kind === "reviewed" ? reviewedKinds.has(e.kind) : e.kind === kind)) &&
            (confidence === "all" || e.confidence === confidence);
        const depths = new Map([[root, 0]]);
        const queue = [root];
        let truncated = false;
        for (let i = 0; i < queue.length; i++) {
            const id = queue[i], depth = depths.get(id);
            if (depth >= hops) continue;
            const neighbors = index.adjacent.get(id).filter(allowed).map(e => e.from === id ? e.to : e.from);
            neighbors.sort((a, b) => a.localeCompare(b));
            for (const other of neighbors) {
                if (depths.has(other)) continue;
                if (depths.size >= cap) { truncated = true; continue; }
                depths.set(other, depth + 1);
                queue.push(other);
            }
        }
        return {
            nodes: Array.from(depths, ([id, depth]) => ({...index.nodes.get(id), depth})),
            edges: index.edges.filter(e => allowed(e) && depths.has(e.from) && depths.has(e.to) && e.from !== e.to),
            truncated
        };
    }

    // Group parallel links for legible SVG; each evidence edge remains in the detail table.
    function bundleEdges(edges) {
        const groups = new Map();
        for (const e of edges) {
            const key = JSON.stringify([e.from, e.to].sort());
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(e);
        }
        return Array.from(groups.values());
    }

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {indexGraph, search, neighborhood, bundleEdges};
    }
    if (typeof document === "undefined") return;

    const byId = id => document.getElementById(id);
    const payload = byId("graph-payload");
    if (!payload) return;
    const graph = JSON.parse(payload.textContent);
    const index = indexGraph(graph);
    const query = byId("graph-query"), nodeKind = byId("graph-node-kind"),
        results = byId("graph-results"), relation = byId("graph-relation"),
        confidence = byId("graph-confidence"), hops = byId("graph-hops"),
        svg = byId("graph-svg"), summary = byId("graph-summary"),
        details = byId("graph-details"), neighbors = byId("graph-neighbors"),
        zoom = byId("graph-zoom"), breadcrumb = byId("graph-breadcrumb");
    const ns = "http://www.w3.org/2000/svg";
    let root = null, history = [], viewWidth = 960, viewHeight = 420;

    function element(tag, label) {
        const el = document.createElement(tag);
        if (label !== undefined) el.textContent = label;
        return el;
    }
    function shape(tag, attrs, label) {
        const el = document.createElementNS(ns, tag);
        for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, String(value));
        if (label !== undefined) el.textContent = label;
        return el;
    }
    function choose(id, remember = true) {
        if (!index.nodes.has(id)) return;
        if (remember && root && root !== id) history.push(root);
        root = id;
        redraw();
    }
    function updateSearch() {
        const matches = search(index, query.value, nodeKind.value);
        results.replaceChildren();
        for (const n of matches.slice(0, 80)) {
            const button = element("button", n.label + " · " + n.kind);
            button.type = "button";
            button.addEventListener("click", () => choose(n.id));
            const li = element("li");
            li.append(button);
            results.append(li);
        }
        byId("graph-match-count").textContent = matches.length + " matches" +
            (matches.length > 80 ? " · first 80 shown; refine search" : "");
    }
    function applyZoom() {
        const scale = Number(zoom.value) / 100;
        svg.setAttribute("width", Math.round(viewWidth * scale));
        svg.setAttribute("height", Math.round(viewHeight * scale));
    }
    function redraw() {
        svg.replaceChildren();
        details.replaceChildren();
        neighbors.replaceChildren();
        byId("graph-back").disabled = history.length === 0;
        if (!root) {
            summary.textContent = "Choose a broker or domain to explore.";
            breadcrumb.textContent = "";
            return;
        }
        const selected = index.nodes.get(root);
        const view = neighborhood(index, root, Number(hops.value), relation.value, confidence.value);
        breadcrumb.textContent = selected.label + " · " + selected.kind;
        summary.textContent = view.nodes.length + " nodes · " + view.edges.length + " evidence edges" +
            (view.truncated ? " · limited to 60 nodes; narrow filters or recenter" : "");
        const columns = [[], [], []];
        for (const n of view.nodes) columns[n.depth].push(n);
        const largest = Math.max(...columns.map(col => col.length));
        viewWidth = Number(hops.value) === 2 ? 1200 : 900;
        viewHeight = Math.max(420, largest * 64 + 64);
        svg.setAttribute("viewBox", "0 0 " + viewWidth + " " + viewHeight);
        applyZoom();
        const pos = new Map();
        const colWidth = viewWidth / (Number(hops.value) + 1);
        for (let col = 0; col < columns.length; col++) {
            columns[col].sort((a,b) => a.label.localeCompare(b.label));
            columns[col].forEach((n,i) => pos.set(n.id, {
                x: colWidth * (col + 0.5),
                y: (viewHeight - 64 * (columns[col].length - 1)) / 2 + i * 64
            }));
        }
        const edgeLayer = shape("g", {"aria-hidden": "true"});
        const nodeLayer = shape("g", {});
        for (const group of bundleEdges(view.edges)) {
            const e = group[0], a = pos.get(e.from), b = pos.get(e.to);
            if (!a || !b) continue;
            const reviewed = group.some(x => reviewedKinds.has(x.kind));
            const line = shape("line", {x1:a.x,y1:a.y,x2:b.x,y2:b.y,
                stroke: reviewed ? "#d3a5ff" : "#75919e", "stroke-width": reviewed ? 2.5 : 1.5,
                "stroke-dasharray": reviewed ? "none" : "6 4"});
            line.append(shape("title", {}, group.map(x => x.kind + " (" + x.confidence + ")").join(", ")));
            edgeLayer.append(line);
        }
        for (const n of view.nodes) {
            const p = pos.get(n.id);
            const group = shape("g", {tabindex:0, role:"button", "aria-label":"Explore " + n.label,
                class:"graph-node", transform:"translate(" + p.x + " " + p.y + ")"});
            const color = n.id === root ? "#e3bb70" : n.kind === "broker" ? "#82e3cf" : "#9cbcff";
            group.append(shape("rect", {x:-120,y:-23,width:240,height:46,rx:n.kind === "domain" ? 3 : 14,
                fill:"#172732",stroke:color,"stroke-width":n.id === root ? 3 : 1.5}));
            const label = n.label.length > 27 ? n.label.slice(0,26) + "…" : n.label;
            group.append(shape("text", {"text-anchor":"middle",y:5,fill:"#e1e9ee","font-size":13}, label));
            group.append(shape("title", {}, n.label + " · " + n.kind));
            group.addEventListener("click", () => choose(n.id));
            group.addEventListener("keydown", event => {
                if (event.key === "Enter" || event.key === " ") { event.preventDefault(); choose(n.id); }
            });
            nodeLayer.append(group);
            if (n.id !== root) {
                const button = element("button", n.label + " · " + n.kind);
                button.type = "button";
                button.addEventListener("click", () => choose(n.id));
                const li = element("li"); li.append(button); neighbors.append(li);
            }
        }
        svg.append(edgeLayer, nodeLayer);
        for (const e of view.edges) {
            const tr = element("tr");
            for (const value of [index.nodes.get(e.from).label, e.kind, index.nodes.get(e.to).label,
                e.confidence, e.source || "Not supplied", e.reviewed_on || "-", e.note || "-"]) tr.append(element("td", value));
            details.append(tr);
        }
        if (!view.edges.length) {
            const tr = element("tr"), td = element("td", "No relationships match these filters.");
            td.colSpan = 7; tr.append(td); details.append(tr);
        }
    }
    query.addEventListener("input", updateSearch);
    nodeKind.addEventListener("change", updateSearch);
    for (const control of [relation, confidence, hops]) control.addEventListener("change", redraw);
    zoom.addEventListener("input", applyZoom);
    byId("graph-back").addEventListener("click", () => {
        if (history.length) choose(history.pop(), false);
    });
    byId("graph-reset").addEventListener("click", () => {
        history = []; root = null; query.value = ""; nodeKind.value = "all";
        relation.value = "all"; confidence.value = "all"; hops.value = "1"; zoom.value = "100";
        updateSearch(); redraw();
    });
    document.addEventListener("fdb:explore-broker", event => {
        const id = event.detail && event.detail.id;
        if (index.nodes.has(id)) choose(id);
    });
    updateSearch(); redraw();
}());
