(() => {
  const TREE_ROW_HEIGHT = 24;
  const TREE_OVERSCAN = 12;

  const state = {
    traces: [],
    selectedId: null,
    detail: null,
    nodesById: new Map(),
    activeTab: "flame",
    dirtyTabs: { flame: false, hotspots: false, tree: false },
    activeAbort: null,
    requestSeq: 0,
    listAbort: null,
    listSeq: 0,
    sortKey: "observed_self_ns",
    sortDesc: true,
    zoomStartNs: 0,
    zoomEndNs: 0,
    rects: [],
    expandedNodes: new Set(),
    visibleTreeRows: [],
  };

  const els = {
    sseBadge: document.getElementById("sse-badge"),
    filterUri: document.getElementById("filter-uri"),
    btnRefresh: document.getElementById("btn-refresh"),
    btnClear: document.getElementById("btn-clear"),
    reqCount: document.getElementById("req-count"),
    traceList: document.getElementById("trace-list"),
    emptyState: document.getElementById("empty-state"),
    traceView: document.getElementById("trace-view"),
    dMethod: document.getElementById("d-method"),
    dUri: document.getElementById("d-uri"),
    dMeta: document.getElementById("d-meta"),
    btnPerfetto: document.getElementById("btn-perfetto"),
    kpiStrip: document.getElementById("kpi-strip"),
    zoomInfo: document.getElementById("zoom-info"),
    btnResetZoom: document.getElementById("btn-reset-zoom"),
    canvas: document.getElementById("flame-canvas"),
    tooltip: document.getElementById("flame-tooltip"),
    hotspotsNote: document.getElementById("hotspots-note"),
    hotspotsBody: document.getElementById("hotspots-body"),
    treeInfo: document.getElementById("tree-info"),
    treeViewport: document.getElementById("tree-viewport"),
    treeSpacer: document.getElementById("tree-spacer"),
    treeRows: document.getElementById("tree-rows"),
    btnTreeExpandRoots: document.getElementById("btn-tree-expand-roots"),
    btnTreeCollapseAll: document.getElementById("btn-tree-collapse-all"),
  };

  function fmtMs(ns) {
    return (ns / 1e6).toFixed(3);
  }

  function fmtMem(bytes) {
    return (bytes / (1024 * 1024)).toFixed(2) + " MiB";
  }

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function colorForName(name, flags, unclosed) {
    if (unclosed) return "#92400e";
    if ((flags & 2) !== 0) return "#991b1b";
    let h = 2166136261;
    for (let i = 0; i < name.length; i++) {
      h ^= name.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const hue = Math.abs(h) % 360;
    const sat = (flags & 1) !== 0 ? 32 : 52;
    const light = (flags & 1) !== 0 ? 30 : 36;
    return `hsl(${hue}, ${sat}%, ${light}%)`;
  }

  async function fetchTraces() {
    if (state.listAbort) {
      state.listAbort.abort();
    }
    const controller = new AbortController();
    state.listAbort = controller;
    const seq = ++state.listSeq;

    const q = els.filterUri.value.trim();
    const url = q ? `/api/traces?limit=100&uri=${encodeURIComponent(q)}` : "/api/traces?limit=100";
    try {
      const resp = await fetch(url, { signal: controller.signal });
      if (!resp.ok) return;
      const data = await resp.json();
      if (seq !== state.listSeq) return;
      state.traces = data.traces || [];
      renderTraceList();
      if (state.selectedId === null && state.traces.length > 0) {
        selectTrace(state.traces[0].id);
      }
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      console.error("Failed to fetch traces:", err);
    }
  }

  function renderTraceList() {
    els.reqCount.textContent = String(state.traces.length);
    if (state.traces.length === 0) {
      els.traceList.innerHTML = '<div class="empty-state">No traces yet</div>';
      return;
    }

    els.traceList.innerHTML = state.traces
      .map((t) => {
        const active = t.id === state.selectedId ? " active" : "";
        const warn = t.incomplete ? ' <span class="badge badge-warn">incomplete</span>' : "";
        return `
          <div class="trace-item${active}" data-id="${t.id}">
            <div class="trace-row-top">
              <span class="method-tag">${esc(t.method)}</span>
              <span class="uri-text" title="${esc(t.uri)}">${esc(t.uri)}</span>
            </div>
            <div class="trace-row-sub">
              <span>${fmtMs(t.duration_ns)} ms · ${fmtMem(t.peak_memory_bytes)}</span>
              <span>${t.total_calls} calls${warn}</span>
            </div>
          </div>`;
      })
      .join("");
  }

  async function selectTrace(id) {
    if (state.activeAbort) {
      state.activeAbort.abort();
    }
    const controller = new AbortController();
    state.activeAbort = controller;
    const seq = ++state.requestSeq;

    state.selectedId = id;
    renderTraceList();

    try {
      const resp = await fetch(`/api/traces/${id}`, { signal: controller.signal });
      if (seq !== state.requestSeq || state.selectedId !== id) {
        return;
      }
      if (!resp.ok) {
        state.detail = null;
        state.nodesById.clear();
        state.visibleTreeRows = [];
        els.emptyState.innerHTML = `<p>Trace #${esc(id)} could not be loaded (HTTP ${resp.status}).</p>`;
        renderDetail();
        return;
      }
      const detail = await resp.json();

      // Guard against out-of-order responses if another request was selected while fetching.
      if (seq !== state.requestSeq || state.selectedId !== id) {
        return;
      }

      state.detail = detail;
      state.nodesById = new Map(detail.nodes.map((n) => [n.id, n]));
      state.zoomStartNs = 0;
      state.zoomEndNs = Math.max(1, detail.summary.duration_ns);
      state.expandedNodes = new Set();
      state.visibleTreeRows = [];
      state.dirtyTabs = { flame: true, hotspots: true, tree: true };
      renderDetail();
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      if (seq === state.requestSeq && state.selectedId === id) {
        state.detail = null;
        state.nodesById.clear();
        state.visibleTreeRows = [];
        els.emptyState.innerHTML = `<p>Failed to load trace #${esc(id)}.</p>`;
        renderDetail();
      }
      console.error("Failed to load trace detail:", err);
    }
  }

  function renderActiveTab() {
    if (!state.detail) return;
    if (state.activeTab === "flame" && state.dirtyTabs.flame) {
      state.dirtyTabs.flame = false;
      renderFlameGraph();
    } else if (state.activeTab === "hotspots" && state.dirtyTabs.hotspots) {
      state.dirtyTabs.hotspots = false;
      renderHotspots();
    } else if (state.activeTab === "tree" && state.dirtyTabs.tree) {
      state.dirtyTabs.tree = false;
      rebuildVisibleTreeRows();
      els.treeViewport.scrollTop = 0;
      renderTreeViewport();
    }
  }

  function renderDetail() {
    const d = state.detail;
    if (!d) {
      els.emptyState.classList.remove("hidden");
      els.traceView.classList.add("hidden");
      return;
    }
    els.emptyState.classList.add("hidden");
    els.traceView.classList.remove("hidden");

    const s = d.summary;
    const a = d.analysis;
    els.dMethod.textContent = s.method;
    els.dUri.textContent = s.uri;
    els.dMeta.textContent =
      `#${s.id} · pid=${s.pid} · mode=${s.mode} · events=${s.event_count} (dropped=${s.dropped_events}) · fiber_switches=${a.fiber_switches}`;
    els.btnPerfetto.href = `/api/traces/${s.id}/chrome-trace`;

    const statusBadge = a.incomplete
      ? '<span class="badge badge-warn">incomplete</span>'
      : '<span class="badge badge-ok">complete</span>';

    els.kpiStrip.innerHTML = [
      ["Duration", `${fmtMs(s.duration_ns)} ms`],
      ["Peak Memory", fmtMem(s.peak_memory_bytes)],
      ["Calls", String(a.total_calls)],
      ["Symbols", String(s.symbol_count)],
      ["Unobserved Tail", `${fmtMs(a.unobserved_tail_ns)} ms`],
      ["Status", statusBadge],
    ]
      .map(
        ([k, v]) => `
        <div class="kpi">
          <div class="kpi-label">${k}</div>
          <div class="kpi-value">${v}</div>
        </div>`
      )
      .join("");

    renderActiveTab();
  }

  function renderHotspots() {
    const d = state.detail;
    if (!d) return;

    if (d.summary.mode === "always_on") {
      els.hotspotsNote.textContent =
        "always_on mode filters internal and /vendor/ calls; Obs Self includes filtered callees.";
      els.hotspotsNote.classList.remove("hidden");
    } else {
      els.hotspotsNote.classList.add("hidden");
    }

    const rows = [...d.hotspots];
    rows.sort((a, b) => {
      const av = a[state.sortKey] ?? 0;
      const bv = b[state.sortKey] ?? 0;
      return state.sortDesc ? bv - av : av - bv;
    });

    const totalNs = Math.max(1, d.summary.duration_ns);
    els.hotspotsBody.innerHTML = rows
      .map((h) => {
        const pct = ((h.observed_self_ns * 100) / totalNs).toFixed(1);
        const inc = h.incomplete ? ' <span class="badge badge-warn">incomplete</span>' : "";
        const loc = h.filename ? `<span class="sym-file">${esc(h.filename)}:${h.line}</span>` : "";
        return `
          <tr>
            <td class="num">${h.call_count}</td>
            <td class="num">${h.recursive_calls}</td>
            <td class="num">${fmtMs(h.wall_ns)}</td>
            <td class="num">${fmtMs(h.active_ns)}</td>
            <td class="num">${fmtMs(h.suspended_ns)}</td>
            <td class="num">${fmtMs(h.unobserved_ns)}</td>
            <td class="num"><strong>${fmtMs(h.observed_self_ns)}</strong></td>
            <td class="num">${pct}%</td>
            <td>${esc(h.name)}${inc}${loc}</td>
          </tr>`;
      })
      .join("");
  }

  function rebuildVisibleTreeRows() {
    const d = state.detail;
    state.visibleTreeRows = [];
    if (!d || !d.root_nodes || d.root_nodes.length === 0) {
      els.treeInfo.textContent = "0 nodes";
      return;
    }

    // Iterative DFS so deep recursion never overflows the JS call stack.
    const stack = [];
    for (let i = d.root_nodes.length - 1; i >= 0; i--) {
      stack.push({ id: d.root_nodes[i], depth: 0 });
    }

    while (stack.length > 0) {
      const item = stack.pop();
      const node = state.nodesById.get(item.id);
      if (!node) continue;
      const hasChildren = node.children && node.children.length > 0;
      const expanded = hasChildren && state.expandedNodes.has(node.id);
      state.visibleTreeRows.push({
        id: node.id,
        depth: item.depth,
        hasChildren,
        expanded,
      });
      if (expanded) {
        for (let i = node.children.length - 1; i >= 0; i--) {
          stack.push({ id: node.children[i], depth: item.depth + 1 });
        }
      }
    }

    els.treeInfo.textContent =
      `${state.visibleTreeRows.length} visible / ${d.nodes.length} total nodes (collapsed by default)`;
  }

  function renderTreeViewport() {
    const d = state.detail;
    const rows = state.visibleTreeRows;
    if (!d || rows.length === 0) {
      els.treeSpacer.style.height = "0px";
      els.treeRows.style.transform = "translateY(0px)";
      els.treeRows.innerHTML = '<div class="empty-state">No function calls recorded.</div>';
      return;
    }

    const totalHeight = rows.length * TREE_ROW_HEIGHT;
    els.treeSpacer.style.height = `${totalHeight}px`;

    const scrollTop = els.treeViewport.scrollTop;
    const viewHeight = els.treeViewport.clientHeight || 400;
    const first = Math.max(0, Math.floor(scrollTop / TREE_ROW_HEIGHT) - TREE_OVERSCAN);
    const last = Math.min(
      rows.length,
      Math.ceil((scrollTop + viewHeight) / TREE_ROW_HEIGHT) + TREE_OVERSCAN
    );

    els.treeRows.style.transform = `translateY(${first * TREE_ROW_HEIGHT}px)`;

    let html = "";
    for (let i = first; i < last; i++) {
      const r = rows[i];
      const node = state.nodesById.get(r.id);
      if (!node) continue;
      const sym = d.symbols[String(node.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
      const toggleChar = r.hasChildren ? (r.expanded ? "-" : "+") : "·";
      let tags = "";
      if (node.fiber_id > 0) {
        tags += ` <span class="badge badge-muted">fiber=${node.fiber_id}</span>`;
      }
      if ((node.flags & 1) !== 0) {
        tags += ' <span class="badge badge-muted">internal</span>';
      }
      if ((node.flags & 2) !== 0) {
        tags += ' <span class="badge badge-err">unwound</span>';
      }
      if (node.unclosed) {
        tags += ` <span class="badge badge-warn">unclosed unobs=${fmtMs(node.unobserved_ns)}ms</span>`;
      }
      const susp = node.suspended_ns > 0 ? ` susp=${fmtMs(node.suspended_ns)}ms` : "";
      const pad = 8 + r.depth * 16;

      html +=
        `<div class="tree-row" style="padding-left:${pad}px" data-node-id="${node.id}">` +
        `<span class="tree-toggle" data-toggle-id="${node.id}">${toggleChar}</span>` +
        `<span>${esc(sym.name)} ` +
        `<span class="tree-metrics">wall=${fmtMs(node.wall_ns)}ms active=${fmtMs(node.active_ns)}ms${susp} self=${fmtMs(node.observed_self_ns)}ms</span>` +
        `${tags}</span>` +
        `</div>`;
    }
    els.treeRows.innerHTML = html;
  }

  function renderFlameGraph() {
    const d = state.detail;
    if (!d) return;

    const canvas = els.canvas;
    const parentWidth = Math.max(400, canvas.parentElement.clientWidth - 2);
    const dpr = window.devicePixelRatio || 1;
    const rowH = 22;
    const padTop = 26;
    const padX = 8;

    const fiberIds = Array.from(new Set(d.nodes.map((n) => n.fiber_id))).sort((a, b) => a - b);
    if (fiberIds.length === 0) fiberIds.push(0);

    const fiberRowOffset = new Map();
    let totalRows = 0;
    for (const fid of fiberIds) {
      fiberRowOffset.set(fid, totalRows);
      let maxDepth = 0;
      for (const n of d.nodes) {
        if (n.fiber_id === fid && n.depth > maxDepth) {
          maxDepth = n.depth;
        }
      }
      totalRows += maxDepth + 2;
    }

    const cssHeight = Math.max(260, padTop + totalRows * rowH + 20);
    canvas.width = Math.floor(parentWidth * dpr);
    canvas.height = Math.floor(cssHeight * dpr);
    canvas.style.width = `${parentWidth}px`;
    canvas.style.height = `${cssHeight}px`;

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, parentWidth, cssHeight);

    const viewStart = state.zoomStartNs;
    const viewEnd = Math.max(viewStart + 1, state.zoomEndNs);
    const viewSpan = viewEnd - viewStart;
    const plotW = parentWidth - padX * 2;

    els.zoomInfo.textContent =
      `Window: ${fmtMs(viewStart)} ms - ${fmtMs(viewEnd)} ms (${fmtMs(viewSpan)} ms)`;

    ctx.fillStyle = "#8b95ab";
    ctx.font = "11px ui-monospace, monospace";
    const ticks = 6;
    for (let i = 0; i <= ticks; i++) {
      const frac = i / ticks;
      const x = padX + frac * plotW;
      const ts = viewStart + frac * viewSpan;
      ctx.strokeStyle = "rgba(139, 149, 171, 0.16)";
      ctx.beginPath();
      ctx.moveTo(x, 18);
      ctx.lineTo(x, cssHeight);
      ctx.stroke();
      ctx.fillText(`${fmtMs(ts)}ms`, Math.min(parentWidth - 62, x + 2), 13);
    }

    if (d.analysis.unobserved_tail_ns > 0 && d.analysis.last_observed_ns < viewEnd) {
      const x0 = padX + Math.max(0, (d.analysis.last_observed_ns - viewStart) / viewSpan) * plotW;
      ctx.fillStyle = "rgba(245, 158, 11, 0.08)";
      ctx.fillRect(x0, padTop, padX + plotW - x0, cssHeight - padTop);
    }

    state.rects = [];

    for (const fid of fiberIds) {
      if (fiberIds.length > 1) {
        const yHdr = padTop + fiberRowOffset.get(fid) * rowH - 4;
        ctx.fillStyle = "#8b95ab";
        ctx.font = "10px ui-monospace, monospace";
        ctx.fillText(fid === 0 ? "Main Fiber" : `Fiber #${fid}`, padX, yHdr);
      }
    }

    ctx.font = "11px ui-monospace, monospace";
    for (const n of d.nodes) {
      const nEnd = Math.max(n.end_ns, n.start_ns + 1);
      if (nEnd < viewStart || n.start_ns > viewEnd) continue;

      const x0 = padX + Math.max(0, (n.start_ns - viewStart) / viewSpan) * plotW;
      const x1 = padX + Math.min(1, (nEnd - viewStart) / viewSpan) * plotW;
      const w = Math.max(1.5, x1 - x0);
      const y = padTop + (fiberRowOffset.get(n.fiber_id) + n.depth) * rowH;
      const h = rowH - 3;

      const sym = d.symbols[String(n.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
      ctx.fillStyle = colorForName(sym.name, n.flags, n.unclosed);
      ctx.fillRect(x0, y, w, h);

      ctx.strokeStyle = "rgba(15, 17, 23, 0.7)";
      ctx.lineWidth = 1;
      ctx.strokeRect(x0 + 0.5, y + 0.5, Math.max(0, w - 1), h - 1);

      if (w >= 36) {
        ctx.save();
        ctx.beginPath();
        ctx.rect(x0 + 3, y, w - 6, h);
        ctx.clip();
        ctx.fillStyle = "#f8fafc";
        ctx.fillText(`${sym.name} (${fmtMs(n.wall_ns)}ms)`, x0 + 4, y + 13);
        ctx.restore();
      }

      state.rects.push({ x: x0, y, w, h, node: n, sym });
    }
  }

  function findRectAt(mx, my) {
    for (let i = state.rects.length - 1; i >= 0; i--) {
      const r = state.rects[i];
      if (mx >= r.x && mx <= r.x + r.w && my >= r.y && my <= r.y + r.h) {
        return r;
      }
    }
    return null;
  }

  function connectSse() {
    const es = new EventSource("/api/events");
    es.onopen = () => {
      els.sseBadge.textContent = "live";
      els.sseBadge.className = "badge badge-ok";
    };
    es.onerror = () => {
      els.sseBadge.textContent = "reconnecting";
      els.sseBadge.className = "badge badge-warn";
    };
    es.addEventListener("trace", (ev) => {
      try {
        const t = JSON.parse(ev.data);
        const filter = els.filterUri.value.trim().toLowerCase();
        if (filter && !t.uri.toLowerCase().includes(filter)) {
          return;
        }
        state.traces = [t, ...state.traces.filter((x) => x.id !== t.id)].slice(0, 200);
        renderTraceList();
        if (state.selectedId === null) {
          selectTrace(t.id);
        }
      } catch (_) {}
    });
  }

  // Event bindings
  els.traceList.addEventListener("click", (e) => {
    const item = e.target.closest(".trace-item");
    if (!item) return;
    selectTrace(Number(item.dataset.id));
  });

  els.btnRefresh.addEventListener("click", fetchTraces);
  els.filterUri.addEventListener("input", fetchTraces);

  els.btnClear.addEventListener("click", async () => {
    if (state.activeAbort) {
      state.activeAbort.abort();
    }
    ++state.requestSeq;
    await fetch("/api/traces", { method: "DELETE" });
    state.traces = [];
    state.selectedId = null;
    state.detail = null;
    state.nodesById.clear();
    state.visibleTreeRows = [];
    els.emptyState.innerHTML =
      '<p>Select a request on the left or execute a PHP request with <code>inspector.enabled=1</code>.</p>';
    renderTraceList();
    renderDetail();
  });

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeTab = btn.dataset.tab;
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${state.activeTab}`).classList.add("active");
      renderActiveTab();
    });
  });

  els.treeViewport.addEventListener("scroll", () => {
    if (state.activeTab === "tree") {
      renderTreeViewport();
    }
  });

  els.treeRows.addEventListener("click", (e) => {
    const toggle = e.target.closest("[data-toggle-id]");
    if (!toggle) return;
    const nodeId = Number(toggle.dataset.toggleId);
    const node = state.nodesById.get(nodeId);
    if (!node || !node.children || node.children.length === 0) return;

    if (state.expandedNodes.has(nodeId)) {
      state.expandedNodes.delete(nodeId);
    } else {
      state.expandedNodes.add(nodeId);
    }
    rebuildVisibleTreeRows();
    renderTreeViewport();
  });

  els.btnTreeExpandRoots.addEventListener("click", () => {
    if (!state.detail) return;
    for (const rid of state.detail.root_nodes) {
      const node = state.nodesById.get(rid);
      if (node && node.children && node.children.length > 0) {
        state.expandedNodes.add(rid);
      }
    }
    rebuildVisibleTreeRows();
    renderTreeViewport();
  });

  els.btnTreeCollapseAll.addEventListener("click", () => {
    state.expandedNodes.clear();
    rebuildVisibleTreeRows();
    els.treeViewport.scrollTop = 0;
    renderTreeViewport();
  });

  document.querySelectorAll(".data-table th[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const key = th.dataset.sort;
      if (state.sortKey === key) {
        state.sortDesc = !state.sortDesc;
      } else {
        state.sortKey = key;
        state.sortDesc = true;
      }
      document.querySelectorAll(".data-table th").forEach((x) => x.classList.remove("sorted"));
      th.classList.add("sorted");
      renderHotspots();
    });
  });

  els.canvas.addEventListener("mousemove", (e) => {
    const bounds = els.canvas.getBoundingClientRect();
    const hit = findRectAt(e.clientX - bounds.left, e.clientY - bounds.top);
    if (!hit) {
      els.tooltip.classList.add("hidden");
      return;
    }
    const n = hit.node;
    const s = hit.sym;
    const loc = s.filename ? `${s.filename}:${s.line}` : "(internal)";
    els.tooltip.innerHTML =
      `<strong>${esc(s.name)}</strong><br>` +
      `<span class="muted">${esc(loc)}</span><br>` +
      `wall: ${fmtMs(n.wall_ns)} ms · active: ${fmtMs(n.active_ns)} ms<br>` +
      `self: ${fmtMs(n.observed_self_ns)} ms · susp: ${fmtMs(n.suspended_ns)} ms` +
      (n.unobserved_ns > 0 ? `<br>unobserved: ${fmtMs(n.unobserved_ns)} ms` : "");
    els.tooltip.style.left = `${Math.min(window.innerWidth - 320, e.clientX + 14)}px`;
    els.tooltip.style.top = `${Math.min(window.innerHeight - 120, e.clientY + 14)}px`;
    els.tooltip.classList.remove("hidden");
  });

  els.canvas.addEventListener("mouseleave", () => {
    els.tooltip.classList.add("hidden");
  });

  els.canvas.addEventListener("click", (e) => {
    const bounds = els.canvas.getBoundingClientRect();
    const hit = findRectAt(e.clientX - bounds.left, e.clientY - bounds.top);
    if (!hit) return;
    state.zoomStartNs = hit.node.start_ns;
    state.zoomEndNs = Math.max(hit.node.start_ns + 1, hit.node.end_ns);
    renderFlameGraph();
  });

  els.canvas.addEventListener("dblclick", () => {
    if (!state.detail) return;
    state.zoomStartNs = 0;
    state.zoomEndNs = Math.max(1, state.detail.summary.duration_ns);
    renderFlameGraph();
  });

  els.btnResetZoom.addEventListener("click", () => {
    if (!state.detail) return;
    state.zoomStartNs = 0;
    state.zoomEndNs = Math.max(1, state.detail.summary.duration_ns);
    renderFlameGraph();
  });

  window.addEventListener("resize", () => {
    if (!state.detail) return;
    state.dirtyTabs.flame = true;
    state.dirtyTabs.tree = true;
    renderActiveTab();
  });

  fetchTraces();
  connectSse();
})();
