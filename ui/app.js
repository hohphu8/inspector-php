(() => {
  const TREE_ROW_HEIGHT = 28;
  const TREE_OVERSCAN = 12;
  const FLAME_ROW_H = 26;
  const FLAME_PAD_TOP = 28;
  const FLAME_PAD_X = 8;
  const MINIMAP_H = 48;
  const DEFAULT_SIDEBAR_W = 380;
  const PREFS_KEY = "inspector_php_ui_prefs_v1";

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      return raw ? JSON.parse(raw) : {};
    } catch (_) {
      return {};
    }
  }

  function savePrefs(patch) {
    try {
      const cur = loadPrefs();
      localStorage.setItem(PREFS_KEY, JSON.stringify({ ...cur, ...patch }));
    } catch (_) {
      // Ignore storage quota or private mode errors.
    }
  }

  const initialPrefs = loadPrefs();

  const state = {
    traces: [],
    quickFilter: "all",
    selectedId: null,
    detail: null,
    baseline: null, // snapshot { id, method, uri, duration_ns, peak_memory_bytes, total_calls, total_queries, total_query_ns, n_plus_one_groups, query_errors }

    // Chronological geometry
    nodesById: new Map(),
    parentById: new Map(),
    fiberIds: [0],
    fiberRowOffset: new Map(),
    baseTotalRows: 2,
    maxSelfNs: 1,

    // Aggregated Left-Heavy Flame geometry (cached per metric: time, mem_growth, mem_released)
    aggLayouts: {
      time: { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
      mem_growth: { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
      mem_released: { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
    },
    symbolMemBreakdown: new Map(),

    // Layout & Tabs
    sidebarWidth: Number.isFinite(initialPrefs.sidebarWidth)
      ? Math.max(240, Math.min(580, initialPrefs.sidebarWidth))
      : DEFAULT_SIDEBAR_W,
    sidebarCollapsed: Boolean(initialPrefs.sidebarCollapsed),
    activeTab: "flame",
    dirtyTabs: {
      flame: false,
      database: false,
      hotspots: false,
      tree: false,
      compare: false,
      network: false,
      insights: false,
      errors: false,
      redis: false,
    },
    activeAbort: null,
    requestSeq: 0,
    listAbort: null,
    listSeq: 0,
    compareAbort: null,
    compareSeq: 0,
    diagnosisAbort: null,
    diagnosisSeq: 0,
    diagnosisData: null,
    diagnosisLoading: false,
    diagnosisError: "",
    insightsCategoryFilter: "all",
    insightsSeverityFilter: "all",
    redisFilter: "all",
    highlightedQueryIndices: new Set(),
    highlightedHttpIndices: new Set(),
    highlightedHotspotSymbolIds: new Set(),
    highlightedErrorIndices: new Set(),
    highlightedRedisIndices: new Set(),
    baselineAbort: null,
    baselineSeq: 0,
    compareData: null,
    compareLoading: false,
    compareError: "",
    compareFnFilter: "all",
    compareInsightFilter: "all",
    compareFnSearch: "",
    compareSortKey: "delta_self_ns",
    compareSortDesc: true,
    sortKey: "observed_self_ns",
    sortDesc: true,

    // Timeline / Flame viewport & animation
    viewMode: initialPrefs.viewMode === "flame" ? "flame" : "timeline",
    flameMetric: ["time", "mem_growth", "mem_released"].includes(initialPrefs.flameMetric)
      ? initialPrefs.flameMetric
      : "time",
    colorMode: ["namespace", "heat", "category"].includes(initialPrefs.colorMode)
      ? initialPrefs.colorMode
      : "namespace",
    zoomStartNs: 0,
    zoomEndNs: 1,
    zoomAnimRaf: null,
    flameRaf: null,
    rects: [],
    sceneCache: null,
    sceneW: 0,
    sceneH: 0,
    minimapCache: null,
    minimapCacheKey: "",

    // Selection, hover, search, range
    selectedSpan: null, // { type: "php", nodeId } | { type: "sql", queryIdx } | { type: "agg", aggId }
    hoveredRect: null,
    hoverX: null,
    rangeSelect: null, // { startNs, endNs }
    searchQuery: "",
    searchExactTarget: null, // { name, filename } for exact symbol navigation from Compare/Hotspots
    searchMatchNodes: new Set(),
    searchMatchQueries: new Set(),
    searchMatchHttp: new Set(),
    searchMatchRedis: new Set(),
    searchMatchAgg: new Set(),
    searchMatches: [],
    searchSummaryText: "",
    searchCursor: -1,

    // Call tree
    expandedNodes: new Set(),
    visibleTreeRows: [],
    highlightedTreeNodeId: null,

    // Live SSE pause
    livePaused: false,
    pendingLiveTraces: [],
    liveNeedsResync: false,

    // Storage retention (CK19)
    storage: null,
    storageSeq: 0,
    pendingDetailPin: null,
    storageCleaning: false,
    storageFetchTimer: null,

    // Distributed Tracing (CK24)
    distributedData: null,
    distributedTraceId: "",
    distributedLoading: false,
    distributedError: "",
    distributedAbort: null,
    distributedSeq: 0,

    // Performance Trends dashboard (CK22)
    trendsOpen: false,
    trendsWindow: ["15m", "1h", "6h", "24h", "7d", "all"].includes(initialPrefs.trendsWindow)
      ? initialPrefs.trendsWindow
      : "1h",
    trendsEndpoint: "",
    trendsSort: "p95",
    trendsOffenderTab: "sql",
    trendsTraceMode: "slowest",
    trendsData: null,
    trendsDataScope: null,
    trendsLoading: false,
    trendsError: "",
    trendsAbort: null,
    trendsSeq: 0,
    trendsInFlight: false,
    trendsInFlightSilent: false,
    trendsInFlightScope: null,
    trendsRefreshPending: false,
    trendsFetchTimer: null,
    trendsHoverBucket: -1,
    trendsChartGeo: null,

    // Drag states
    canvasDrag: null,
    minimapDrag: null,
    sidebarDrag: null,

    // Toast timer
    toastTimer: null,
  };

  const els = {
    layout: document.getElementById("layout"),
    sidebar: document.getElementById("sidebar"),
    sidebarResizer: document.getElementById("sidebar-resizer"),
    btnToggleSidebar: document.getElementById("btn-toggle-sidebar"),
    sseBadge: document.getElementById("sse-badge"),
    btnPauseLive: document.getElementById("btn-pause-live"),
    baselinePill: document.getElementById("baseline-pill"),
    baselinePillText: document.getElementById("baseline-pill-text"),
    btnUnpinBaseline: document.getElementById("btn-unpin-baseline"),
    filterUri: document.getElementById("filter-uri"),
    quickFilters: document.getElementById("quick-filters"),
    btnRefresh: document.getElementById("btn-refresh"),
    btnClear: document.getElementById("btn-clear"),
    btnShortcuts: document.getElementById("btn-shortcuts"),
    btnToggleTrends: document.getElementById("btn-toggle-trends"),
    trendsView: document.getElementById("trends-view"),
    trendsScopeBadge: document.getElementById("trends-scope-badge"),
    trendsSubtitle: document.getElementById("trends-subtitle"),
    trendsWindowGroup: document.getElementById("trends-window-group"),
    trendsEpPill: document.getElementById("trends-ep-pill"),
    trendsEpPillText: document.getElementById("trends-ep-pill-text"),
    btnClearTrendsEp: document.getElementById("btn-clear-trends-ep"),
    btnTrendsRefresh: document.getElementById("btn-trends-refresh"),
    btnTrendsBack: document.getElementById("btn-trends-back"),
    trendsNotice: document.getElementById("trends-notice"),
    trendsKpiStrip: document.getElementById("trends-kpi-strip"),
    trendsChartWrap: document.getElementById("trends-chart-wrap"),
    trendsChart: document.getElementById("trends-chart"),
    trendsChartTooltip: document.getElementById("trends-chart-tooltip"),
    trendsEpCount: document.getElementById("trends-ep-count"),
    trendsEndpointsBody: document.getElementById("trends-endpoints-body"),
    trendsOffenderTabs: document.getElementById("trends-offender-tabs"),
    trendsSqlBadge: document.getElementById("trends-sql-badge"),
    trendsHttpBadge: document.getElementById("trends-http-badge"),
    trendsRedisBadge: document.getElementById("trends-redis-badge"),
    trendsOffenderSql: document.getElementById("trends-offender-sql"),
    trendsOffenderHttp: document.getElementById("trends-offender-http"),
    trendsOffenderRedis: document.getElementById("trends-offender-redis"),
    trendsSqlBody: document.getElementById("trends-sql-body"),
    trendsHttpBody: document.getElementById("trends-http-body"),
    trendsRedisBody: document.getElementById("trends-redis-body"),
    trendsTraceMode: document.getElementById("trends-trace-mode"),
    trendsTracesBody: document.getElementById("trends-traces-body"),
    reqCount: document.getElementById("req-count"),
    traceList: document.getElementById("trace-list"),
    emptyState: document.getElementById("empty-state"),
    traceView: document.getElementById("trace-view"),
    dMethod: document.getElementById("d-method"),
    dUri: document.getElementById("d-uri"),
    dMeta: document.getElementById("d-meta"),
    btnPinTrace: document.getElementById("btn-pin-trace"),
    btnPinBaseline: document.getElementById("btn-pin-baseline"),
    btnPerfetto: document.getElementById("btn-perfetto"),
    storagePanel: document.getElementById("storage-panel"),
    storageSizeText: document.getElementById("storage-size-text"),
    storageBarTrack: document.getElementById("storage-bar-track"),
    storageBarFill: document.getElementById("storage-bar-fill"),
    storageMeta: document.getElementById("storage-meta"),
    storagePolicy: document.getElementById("storage-policy"),
    btnStorageClean: document.getElementById("btn-storage-clean"),
    kpiStrip: document.getElementById("kpi-strip"),
    btnModeTimeline: document.getElementById("btn-mode-timeline"),
    btnModeFlame: document.getElementById("btn-mode-flame"),
    flameMetricGroup: document.getElementById("flame-metric-group"),
    btnMetricTime: document.getElementById("btn-metric-time"),
    btnMetricGrowth: document.getElementById("btn-metric-growth"),
    btnMetricReleased: document.getElementById("btn-metric-released"),
    flameSearch: document.getElementById("flame-search"),
    flameSearchInfo: document.getElementById("flame-search-info"),
    btnMatchPrev: document.getElementById("btn-match-prev"),
    btnMatchNext: document.getElementById("btn-match-next"),
    flameColorMode: document.getElementById("flame-color-mode"),
    zoomInfo: document.getElementById("zoom-info"),
    btnResetZoom: document.getElementById("btn-reset-zoom"),
    minimap: document.getElementById("flame-minimap"),
    flameWrap: document.getElementById("flame-wrap"),
    canvas: document.getElementById("flame-canvas"),
    tooltip: document.getElementById("flame-tooltip"),
    spanInspector: document.getElementById("span-inspector"),
    hotspotsNote: document.getElementById("hotspots-note"),
    hotspotsBody: document.getElementById("hotspots-body"),
    tabDbBadge: document.getElementById("tab-db-badge"),
    tabCompareBadge: document.getElementById("tab-compare-badge"),
    tabNetBadge: document.getElementById("tab-net-badge"),
    tabInsightsBadge: document.getElementById("tab-insights-badge"),
    tabErrBadge: document.getElementById("tab-err-badge"),
    tabRedisBadge: document.getElementById("tab-redis-badge"),
    tabDistBadge: document.getElementById("tab-dist-badge"),
    compareRoot: document.getElementById("compare-root"),
    insightsRoot: document.getElementById("insights-root"),
    distRoot: document.getElementById("dist-root"),
    errSummary: document.getElementById("err-summary"),
    errAlerts: document.getElementById("err-alerts"),
    errListBody: document.getElementById("err-list-body"),
    redisSummary: document.getElementById("redis-summary"),
    redisAlerts: document.getElementById("redis-alerts"),
    redisGroupsWrap: document.getElementById("redis-groups-wrap"),
    redisGroupsBody: document.getElementById("redis-groups-body"),
    redisFilterChips: document.getElementById("redis-filter-chips"),
    redisListBody: document.getElementById("redis-list-body"),
    dbAlerts: document.getElementById("db-alerts"),
    dbQueriesBody: document.getElementById("db-queries-body"),
    netSummary: document.getElementById("net-summary"),
    netAlerts: document.getElementById("net-alerts"),
    netGroupsWrap: document.getElementById("net-groups-wrap"),
    netGroupsBody: document.getElementById("net-groups-body"),
    netWaterfallBody: document.getElementById("net-waterfall-body"),
    treeInfo: document.getElementById("tree-info"),
    treeViewport: document.getElementById("tree-viewport"),
    treeSpacer: document.getElementById("tree-spacer"),
    treeRows: document.getElementById("tree-rows"),
    btnTreeExpandRoots: document.getElementById("btn-tree-expand-roots"),
    btnTreeCollapseAll: document.getElementById("btn-tree-collapse-all"),
    shortcutsModal: document.getElementById("shortcuts-modal"),
    btnCloseShortcuts: document.getElementById("btn-close-shortcuts"),
    toast: document.getElementById("toast"),
  };

  function clamp(v, lo, hi) {
    return Math.max(lo, Math.min(hi, v));
  }

  function fmtMs(ns) {
    return (ns / 1e6).toFixed(3);
  }

  function fmtDur(ns) {
    if (!Number.isFinite(ns) || ns <= 0) return "0 ns";
    if (ns < 1_000) return `${Math.round(ns)} ns`;
    if (ns < 1_000_000) return `${(ns / 1e3).toFixed(2)} µs`;
    return `${(ns / 1e6).toFixed(3)} ms`;
  }

  function fmtMem(bytes) {
    return (bytes / (1024 * 1024)).toFixed(2) + " MiB";
  }

  function fmtBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
    if (bytes < 1024) return `${Math.round(bytes)} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  }

  function fmtSignedBytes(bytes) {
    if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "N/A";
    const mag = Math.abs(bytes);
    if (mag < 0.5) return "0 B";
    const sign = bytes > 0 ? "+" : "-";
    return `${sign}${fmtBytes(mag)}`;
  }

  function fmtGrowthBytes(bytes) {
    if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "N/A";
    if (bytes < 0.5) return "0 B";
    return `+${fmtBytes(bytes)}`;
  }

  function fmtReleasedBytes(bytes) {
    if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "N/A";
    if (bytes < 0.5) return "0 B";
    return `-${fmtBytes(bytes)}`;
  }

  function memSignClass(bytes) {
    if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes === 0) {
      return "delta-neutral";
    }
    return bytes > 0 ? "mem-growth" : "mem-released";
  }

  const OBSERVER_MEM_NOTE_HTML =
    '<div class="inspector-mem-note">Memory delta is measured via <code>zend_memory_usage(0)</code> at Zend Observer <code>FuncEnd</code> (before local variable cleanup), not allocator-level total allocated bytes.</div>';

  function detailHasMemory() {
    return Boolean(state.detail && state.detail.analysis && state.detail.analysis.has_memory);
  }

  function isMemoryFlameMetric(metric) {
    return metric === "mem_growth" || metric === "mem_released";
  }

  function effectiveFlameMetric() {
    if (state.viewMode !== "flame") return "time";
    if (!detailHasMemory()) return "time";
    return state.flameMetric;
  }

  function activeAggLayout() {
    return state.aggLayouts[effectiveFlameMetric()] || state.aggLayouts.time;
  }

  function emptyAggLayouts() {
    return {
      time: { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
      mem_growth: { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
      mem_released: { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
    };
  }

  function renderSqlDriverBadge(driver) {
    const d = (driver || "pdo").toLowerCase();
    if (d === "mysqli") {
      return '<span class="badge badge-accent">MySQLi</span>';
    }
    if (d === "mixed") {
      return '<span class="badge badge-warn">PDO+MySQLi</span>';
    }
    return '<span class="badge badge-muted">PDO</span>';
  }

  function sqlDriverLabel(driver) {
    const d = (driver || "pdo").toLowerCase();
    if (d === "mysqli") return "MySQLi";
    if (d === "mixed") return "PDO+MySQLi";
    return "PDO";
  }

  function renderHttpStatusHtml(h) {
    const parts = [];
    if (h.status_code > 0) {
      const cls =
        h.status_code >= 400
          ? "badge-err"
          : h.error || h.status_code >= 300
            ? "badge-warn"
            : "badge-ok";
      parts.push(`<span class="badge ${cls}">${h.status_code}</span>`);
      if (h.error && h.status_code < 400) {
        parts.push(
          h.curl_errno > 0
            ? `<span class="badge badge-err">cURL #${h.curl_errno}</span>`
            : '<span class="badge badge-err">transfer err</span>'
        );
      } else if (h.curl_errno > 0) {
        parts.push(`<span class="badge badge-err">cURL #${h.curl_errno}</span>`);
      }
    } else {
      parts.push(
        h.curl_errno > 0
          ? `<span class="badge badge-err">cURL #${h.curl_errno}</span>`
          : '<span class="badge badge-err">error</span>'
      );
    }
    return parts.join(" ");
  }

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shortSymbolName(name) {
    if (!name) return "<unknown>";
    const idx = name.lastIndexOf("\\");
    return idx !== -1 ? name.slice(idx + 1) : name;
  }

  function activeTotalDurNs() {
    if (!state.detail) return 1;
    if (state.viewMode === "flame") {
      return Math.max(1, activeAggLayout().totalWeight);
    }
    let dur = Math.max(1, state.detail.summary.duration_ns || 1);
    const qs = state.detail.queries || [];
    for (let i = 0; i < qs.length; i++) {
      const end = qs[i].start_ns + Math.max(1, qs[i].duration_ns);
      if (end > dur) dur = end;
    }
    const hrs = state.detail.http_requests || [];
    for (let i = 0; i < hrs.length; i++) {
      const end = hrs[i].start_ns + Math.max(1, hrs[i].duration_ns);
      if (end > dur) dur = end;
    }
    const rds = state.detail.redis_commands || [];
    for (let i = 0; i < rds.length; i++) {
      const end = rds[i].start_ns + Math.max(1, rds[i].duration_ns);
      if (end > dur) dur = end;
    }
    return dur;
  }

  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      els.toast.classList.add("hidden");
    }, 1800);
  }

  async function copyText(text, label = "Copied") {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast(label);
        return;
      }
    } catch (_) {
      // Fallback below.
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(label);
    } catch (_) {
      showToast("Copy failed");
    }
    document.body.removeChild(ta);
  }

  // ---- Layout / Sidebar Preferences ----

  function applySidebarState() {
    document.documentElement.style.setProperty("--sidebar-w", `${state.sidebarWidth}px`);
    els.layout.classList.toggle("sidebar-collapsed", state.sidebarCollapsed);
    els.btnToggleSidebar.classList.toggle("btn-primary", !state.sidebarCollapsed);
  }

  function toggleSidebar() {
    state.sidebarCollapsed = !state.sidebarCollapsed;
    applySidebarState();
    savePrefs({ sidebarCollapsed: state.sidebarCollapsed });
    if (state.detail) {
      state.minimapCacheKey = "";
      state.dirtyTabs.flame = true;
      state.dirtyTabs.tree = true;
      renderActiveTab();
    }
  }

  function applyViewModeUI() {
    els.btnModeTimeline.classList.toggle("active", state.viewMode === "timeline");
    els.btnModeFlame.classList.toggle("active", state.viewMode === "flame");
    els.flameColorMode.value = state.colorMode;

    const hasMem = detailHasMemory();
    const effMetric = effectiveFlameMetric();
    const inMemFlame = state.viewMode === "flame" && isMemoryFlameMetric(effMetric);

    els.btnMetricTime.classList.toggle("active", effMetric === "time");
    els.btnMetricGrowth.classList.toggle("active", state.viewMode === "flame" && effMetric === "mem_growth");
    els.btnMetricGrowth.classList.toggle("seg-mem-growth", state.viewMode === "flame" && effMetric === "mem_growth");
    els.btnMetricReleased.classList.toggle("active", state.viewMode === "flame" && effMetric === "mem_released");
    els.btnMetricReleased.classList.toggle("seg-mem-released", state.viewMode === "flame" && effMetric === "mem_released");

    const disableMemBtns = Boolean(state.detail && !hasMem);
    els.btnMetricGrowth.disabled = disableMemBtns;
    els.btnMetricReleased.disabled = disableMemBtns;
    els.btnMetricGrowth.title = disableMemBtns
      ? "Memory capture disabled for this trace (enable inspector.memory_enabled=1)"
      : "Bottom-up positive self memory growth (warm red/orange)";
    els.btnMetricReleased.title = disableMemBtns
      ? "Memory capture disabled for this trace (enable inspector.memory_enabled=1)"
      : "Bottom-up negative self memory released (cool cyan/emerald)";

    els.flameColorMode.disabled = inMemFlame;
    els.flameColorMode.title = inMemFlame
      ? "Memory Flame Graph uses dedicated growth/released heat colors"
      : "Color spans by namespace, self-time heat, or category";
  }

  function setViewMode(mode) {
    if (mode !== "timeline" && mode !== "flame") return;
    if (state.viewMode === mode) return;
    state.viewMode = mode;
    savePrefs({ viewMode: mode });
    applyViewModeUI();
    state.selectedSpan = null;
    state.hoveredRect = null;
    state.rangeSelect = null;
    state.minimapCacheKey = "";
    if (state.detail) {
      cancelZoomAnim();
      state.zoomStartNs = 0;
      state.zoomEndNs = activeTotalDurNs();
      recomputeFlameSearch();
      if (state.activeTab === "flame") {
        renderFlameGraph();
        renderSpanInspector();
      } else {
        state.dirtyTabs.flame = true;
      }
    }
  }

  function setFlameMetric(metric) {
    if (!["time", "mem_growth", "mem_released"].includes(metric)) return;
    if (isMemoryFlameMetric(metric) && state.detail && !detailHasMemory()) {
      showToast("Memory capture disabled for this trace (N/A)");
      return;
    }
    state.flameMetric = metric;
    savePrefs({ flameMetric: metric });
    if (isMemoryFlameMetric(metric) && state.viewMode !== "flame") {
      state.viewMode = "flame";
      savePrefs({ viewMode: "flame" });
    }
    applyViewModeUI();
    state.selectedSpan = null;
    state.hoveredRect = null;
    state.rangeSelect = null;
    state.minimapCacheKey = "";
    if (state.detail) {
      cancelZoomAnim();
      state.zoomStartNs = 0;
      state.zoomEndNs = activeTotalDurNs();
      recomputeFlameSearch();
      if (state.activeTab === "flame") {
        renderFlameGraph();
        renderSpanInspector();
      } else {
        state.dirtyTabs.flame = true;
      }
    }
  }

  // ---- Color & Label Helpers ----

  function colorForMetrics(selfNs, maxSelf, flags, unclosed, sym) {
    if (unclosed) return "#92400e";
    if ((flags & 2) !== 0) return "#991b1b";

    if (state.colorMode === "heat") {
      const ratio = clamp(Math.sqrt((selfNs || 0) / Math.max(1, maxSelf)), 0, 1);
      const hue = Math.round(215 - ratio * 211);
      const sat = Math.round(46 + ratio * 38);
      const light = Math.round(31 + ratio * 16);
      return `hsl(${hue}, ${sat}%, ${light}%)`;
    }

    if (state.colorMode === "category") {
      if ((flags & 1) !== 0) return "#475569";
      const fn = (sym && sym.filename) || "";
      if (fn.includes("/vendor/")) return "#6d28d9";
      return "#1d4ed8";
    }

    const name = (sym && sym.name) || "<unknown>";
    const nsIdx = name.lastIndexOf("::");
    const key = nsIdx > 0 ? name.slice(0, nsIdx) : name;
    let h = 2166136261;
    for (let i = 0; i < key.length; i++) {
      h ^= key.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const hue = Math.abs(h) % 360;
    return `hsl(${hue}, 54%, 38%)`;
  }

  function colorForAggNode(agg, maxSelf, sym, metric) {
    if (metric === "mem_growth") {
      if (agg.selfWeight <= 0) return "#5b3b24";
      const ratio = clamp(Math.sqrt(agg.selfWeight / Math.max(1, maxSelf)), 0, 1);
      const hue = Math.round(34 - ratio * 30);
      const sat = Math.round(64 + ratio * 22);
      const light = Math.round(35 + ratio * 13);
      return `hsl(${hue}, ${sat}%, ${light}%)`;
    }
    if (metric === "mem_released") {
      if (agg.selfWeight <= 0) return "#1e3a4c";
      const ratio = clamp(Math.sqrt(agg.selfWeight / Math.max(1, maxSelf)), 0, 1);
      const hue = Math.round(196 - ratio * 44);
      const sat = Math.round(54 + ratio * 22);
      const light = Math.round(31 + ratio * 12);
      return `hsl(${hue}, ${sat}%, ${light}%)`;
    }
    return colorForMetrics(agg.totalSelfNs, maxSelf, agg.flags, agg.unclosed, sym);
  }

  function formatSpanLabel(ctx, name, suffix, maxWidth) {
    const full = `${name} ${suffix}`;
    if (ctx.measureText(full).width <= maxWidth) return full;
    if (ctx.measureText(name).width <= maxWidth) return name;

    const sep = name.lastIndexOf("\\");
    if (sep !== -1) {
      const shortCls = name.slice(sep + 1);
      const shortFull = `${shortCls} ${suffix}`;
      if (ctx.measureText(shortFull).width <= maxWidth) return shortFull;
      if (ctx.measureText(shortCls).width <= maxWidth) return shortCls;
    }

    const methodSep = name.lastIndexOf("::");
    if (methodSep !== -1) {
      return name.slice(methodSep + 2);
    }
    return name;
  }

  // ---- Live SSE Pause ----

  function updatePauseButton() {
    if (state.livePaused) {
      const n = state.pendingLiveTraces.length;
      els.btnPauseLive.textContent = n > 0 ? `Resume (+${n})` : "Resume";
      els.btnPauseLive.classList.add("btn-warn");
    } else {
      els.btnPauseLive.textContent = "Pause";
      els.btnPauseLive.classList.remove("btn-warn");
    }
  }

  function toggleLivePause() {
    state.livePaused = !state.livePaused;
    if (!state.livePaused) {
      const added = state.pendingLiveTraces.length;
      state.pendingLiveTraces = [];
      state.liveNeedsResync = false;
      fetchTraces(true);
      fetchStorage();
      if (state.trendsOpen) {
        loadTrends(true);
      }
      if (state.detail?.summary?.trace_id) loadDistributed(state.detail.summary.trace_id);
      showToast(added > 0 ? `Live stream resumed (+${added} traces)` : "Live stream resumed");
    } else {
      if (state.trendsFetchTimer) {
        clearTimeout(state.trendsFetchTimer);
        state.trendsFetchTimer = null;
      }
      state.trendsRefreshPending = false;
      if (state.trendsInFlight && state.trendsInFlightSilent && state.trendsAbort) {
        // Keep the controller until loadTrends' finally clears the in-flight state.
        state.trendsAbort.abort();
      }
      showToast("Live stream paused");
    }
    updatePauseButton();
  }

  // ---- Baseline Comparison ----

  function makeBaselineSnapshot(detail) {
    const queries = detail.queries || [];
    const queryErrors = queries.reduce((acc, q) => acc + (q.error ? 1 : 0), 0);
    return {
      id: detail.summary.id,
      summary_loaded: true,
      method: detail.summary.method,
      uri: detail.summary.uri,
      duration_ns: detail.summary.duration_ns,
      peak_memory_bytes: detail.summary.peak_memory_bytes,
      has_memory: Boolean(detail.analysis.has_memory),
      has_total_net_memory: Boolean(detail.analysis.has_total_net_memory),
      total_net_memory_bytes: detail.analysis.has_total_net_memory
        ? detail.analysis.total_net_memory_bytes
        : null,
      mem_loaded: true,
      total_calls: detail.analysis.total_calls,
      total_queries: detail.analysis.total_queries || 0,
      total_query_ns: detail.analysis.total_query_ns || 0,
      n_plus_one_groups: detail.analysis.n_plus_one_groups || 0,
      query_errors: queryErrors,
      total_http_requests: detail.analysis.total_http_requests || 0,
      total_http_ns: detail.analysis.total_http_ns || 0,
      http_errors: detail.analysis.http_errors || 0,
      repeated_http_groups: detail.analysis.repeated_http_groups || 0,
      total_errors: detail.analysis.total_errors || 0,
      uncaught_count: detail.analysis.uncaught_count || 0,
      has_error_capture: detail.analysis.has_error_capture !== false,
      errors_truncated: Boolean(detail.analysis.errors_truncated),
      err_loaded: true,
      total_redis: detail.analysis.total_redis_commands || 0,
      total_redis_ns: detail.analysis.total_redis_ns || 0,
      redis_errors: detail.analysis.redis_errors || 0,
      has_redis_capture: detail.analysis.has_redis_capture !== false,
      redis_truncated: Boolean(detail.analysis.redis_truncated),
      redis_loaded: true,
    };
  }

  function makeBaselineFromSummary(s) {
    return {
      id: s.id,
      summary_loaded: true,
      method: s.method,
      uri: s.uri,
      duration_ns: s.duration_ns,
      peak_memory_bytes: s.peak_memory_bytes,
      has_memory: Boolean(s.has_memory),
      has_total_net_memory: false,
      total_net_memory_bytes: null,
      mem_loaded: !s.has_memory,
      total_calls: s.total_calls,
      total_queries: s.query_count || 0,
      total_query_ns: s.query_time_ns || 0,
      n_plus_one_groups: s.n_plus_one_count || 0,
      query_errors: s.query_errors || 0,
      total_http_requests: s.http_count || 0,
      total_http_ns: s.http_time_ns || 0,
      http_errors: s.http_errors || 0,
      repeated_http_groups: s.http_repeated_count || 0,
      total_errors: s.error_count || 0,
      uncaught_count: s.uncaught_count || 0,
      has_error_capture: false,
      errors_truncated: false,
      err_loaded: false,
      total_redis: s.redis_count || 0,
      total_redis_ns: s.redis_time_ns || 0,
      redis_errors: s.redis_errors || 0,
      has_redis_capture: false,
      redis_truncated: false,
      redis_loaded: false,
    };
  }

  function cancelBaselineHydration() {
    if (state.baselineAbort) {
      state.baselineAbort.abort();
      state.baselineAbort = null;
    }
    ++state.baselineSeq;
  }

  async function hydrateBaselineMemory(baseId) {
    if (
      !state.baseline ||
      state.baseline.id !== baseId ||
      (state.baseline.summary_loaded !== false &&
        state.baseline.mem_loaded &&
        state.baseline.err_loaded &&
        state.baseline.redis_loaded)
    ) {
      return;
    }
    cancelBaselineHydration();
    const controller = new AbortController();
    state.baselineAbort = controller;
    const seq = state.baselineSeq;

    try {
      const resp = await fetch(`/api/traces/${baseId}`, { signal: controller.signal });
      if (seq !== state.baselineSeq || !state.baseline || state.baseline.id !== baseId) return;
      if (resp.status === 404) {
        clearBaselineState();
        renderTraceList();
        renderDetail();
        renderActiveTab();
        showToast(`Baseline trace #${baseId} no longer exists`);
        return;
      }
      if (!resp.ok) return;
      const detail = await resp.json();
      if (seq !== state.baselineSeq || !state.baseline || state.baseline.id !== baseId) return;
      state.baseline = makeBaselineSnapshot(detail);
      renderTraceList();
      if (state.detail) {
        renderDetail();
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
    }
  }

  function updateBaselineUI() {
    if (state.baseline) {
      els.baselinePillText.textContent = `Baseline #${state.baseline.id}`;
      els.baselinePill.title =
        state.baseline.summary_loaded === false
          ? `Loading baseline #${state.baseline.id}...`
          : `${state.baseline.method} ${state.baseline.uri} (${fmtMs(state.baseline.duration_ns)} ms)`;
      els.baselinePill.classList.remove("hidden");
    } else {
      els.baselinePill.classList.add("hidden");
    }

    if (state.detail && state.baseline && state.baseline.id === state.detail.summary.id) {
      els.btnPinBaseline.textContent = "Unpin Baseline";
      els.btnPinBaseline.classList.add("btn-primary");
      els.tabCompareBadge.textContent = "base";
      els.tabCompareBadge.className = "badge badge-muted";
      els.tabCompareBadge.classList.remove("hidden");
    } else if (state.detail && state.baseline) {
      els.btnPinBaseline.textContent = "Pin Baseline";
      els.btnPinBaseline.classList.remove("btn-primary");
      els.tabCompareBadge.textContent = `vs #${state.baseline.id}`;
      els.tabCompareBadge.className = "badge badge-accent";
      els.tabCompareBadge.classList.remove("hidden");
    } else {
      els.btnPinBaseline.textContent = "Pin Baseline";
      els.btnPinBaseline.classList.remove("btn-primary");
      els.tabCompareBadge.classList.add("hidden");
    }
  }

  function formatDeltaHtml(diff, unitFmt, baseVal, lowerIsBetter = true) {
    if (diff === 0) {
      return '<div class="kpi-delta neutral">±0 vs base</div>';
    }
    const sign = diff > 0 ? "+" : "-";
    const absStr = unitFmt(Math.abs(diff));
    const pct = baseVal > 0 ? ` (${sign}${((Math.abs(diff) * 100) / baseVal).toFixed(1)}%)` : "";
    const isBetter = lowerIsBetter ? diff < 0 : diff > 0;
    const cls = isBetter ? "better" : "worse";
    return `<div class="kpi-delta ${cls}">${sign}${absStr}${pct}</div>`;
  }

  // ---- Storage Retention & Trace Pinning (CK19) ----

  function fmtRetentionDur(sec) {
    if (!sec || sec <= 0) return "unlimited";
    if (sec % 86400 === 0) return `${sec / 86400}d`;
    if (sec % 3600 === 0) return `${sec / 3600}h`;
    if (sec % 60 === 0) return `${sec / 60}m`;
    return `${sec}s`;
  }

  function renderStoragePanel() {
    if (!els.storagePanel) return;
    const st = state.storage;
    if (!st || !st.metrics || !st.policy || !st.cleanup) {
      els.storageSizeText.textContent = "—";
      els.storageBarFill.style.width = "0%";
      els.storageMeta.innerHTML = '<span class="muted">Loading storage stats...</span>';
      els.storagePolicy.textContent = "";
      return;
    }

    const m = st.metrics;
    const p = st.policy;
    const c = st.cleanup;

    const diskStr = fmtBytes(m.disk_bytes || 0);
    const maxSizeStr = p.max_db_size_bytes > 0 ? fmtBytes(p.max_db_size_bytes) : "";
    els.storageSizeText.textContent = maxSizeStr ? `${diskStr} / ${maxSizeStr}` : diskStr;
    els.storageSizeText.title =
      `DB: ${fmtBytes(m.db_file_bytes || 0)} | WAL: ${fmtBytes(m.wal_file_bytes || 0)} | ` +
      `Active: ${fmtBytes(m.active_bytes || 0)} | Reclaimable: ${fmtBytes(m.reclaimable_bytes || 0)} | ` +
      `auto_vacuum=${m.auto_vacuum_mode || "none"}`;

    let pct = 0;
    let barTitle = `Disk: ${diskStr}`;
    if (p.max_db_size_bytes > 0) {
      pct = clamp(((m.disk_bytes || 0) * 100) / p.max_db_size_bytes, 0, 100);
      barTitle = `Disk ${diskStr} / ${maxSizeStr} (${pct.toFixed(1)}%)`;
    } else if (p.max_traces > 0) {
      pct = clamp(((m.trace_count || 0) * 100) / p.max_traces, 0, 100);
      barTitle = `Traces ${m.trace_count} / ${p.max_traces} (${pct.toFixed(1)}%)`;
    }
    els.storageBarTrack.title = barTitle;
    els.storageBarFill.style.width = `${pct.toFixed(1)}%`;
    els.storageBarFill.className =
      "storage-bar-fill" + (pct >= 90 ? " err" : pct >= 75 ? " warn" : "");

    const metaParts = [
      `<span>${m.trace_count || 0} traces</span>`,
      `<span class="muted">·</span>`,
      `<span title="Pinned traces are protected from auto-cleanup and default Clear">${m.pinned_count || 0} pinned</span>`,
    ];
    if ((c.deleted_total || 0) > 0) {
      const breakdown = `age: ${c.deleted_by_age || 0}, count: ${c.deleted_by_count || 0}, size: ${c.deleted_by_size || 0}, checkpoints: ${c.wal_checkpoints || 0}`;
      metaParts.push(`<span class="muted">·</span>`);
      metaParts.push(
        `<span class="muted" title="${esc(breakdown)}">${c.deleted_total} cleaned</span>`
      );
    }
    if (c.pinned_blocked) {
      metaParts.push(
        '<span class="badge badge-warn" title="All remaining traces are pinned, so retention limits cannot evict more until unpinned">pinned limit</span>'
      );
    }
    els.storageMeta.innerHTML = metaParts.join(" ");

    const limits = [];
    if (p.max_traces > 0) limits.push(`${p.max_traces.toLocaleString()} max`);
    if (p.max_db_size_bytes > 0) limits.push(fmtBytes(p.max_db_size_bytes));
    if (p.retention_seconds > 0) limits.push(fmtRetentionDur(p.retention_seconds));
    els.storagePolicy.textContent =
      limits.length > 0 ? `Retention: ${limits.join(" · ")}` : "Retention: unlimited";
  }

  async function fetchStorage() {
    const seq = ++state.storageSeq;
    try {
      const resp = await fetch("/api/storage");
      if (!resp.ok) return;
      const data = await resp.json();
      if (seq !== state.storageSeq) return;
      state.storage = data;
      renderStoragePanel();
    } catch (_) {
      // Ignore transient network errors.
    }
  }

  function scheduleStorageFetch() {
    if (state.storageFetchTimer) return;
    state.storageFetchTimer = setTimeout(() => {
      state.storageFetchTimer = null;
      fetchStorage();
    }, 800);
  }

  async function triggerStorageCleanup() {
    if (state.storageCleaning) return;
    state.storageCleaning = true;
    if (els.btnStorageClean) {
      els.btnStorageClean.disabled = true;
      els.btnStorageClean.textContent = "...";
    }
    try {
      const resp = await fetch("/api/storage/cleanup", { method: "POST" });
      if (!resp.ok) {
        showToast(`Storage cleanup failed (HTTP ${resp.status})`);
        return;
      }
      const data = await resp.json();
      state.storage = data;
      renderStoragePanel();
      const deleted = Number(data.just_deleted) || 0;
      if (deleted > 0) {
        if (state.livePaused) {
          state.liveNeedsResync = true;
        } else {
          fetchTraces(false, true);
        }
        showToast(`Cleaned ${deleted} trace${deleted === 1 ? "" : "s"}`);
      } else if (data.cleanup && data.cleanup.pinned_blocked) {
        showToast("Pinned traces exceed retention limits (unpin traces to free space)");
      } else if (
        data.policy &&
        data.policy.max_db_size_bytes > 0 &&
        data.metrics &&
        (data.metrics.active_bytes || 0) > data.policy.max_db_size_bytes
      ) {
        showToast("Cleanup complete (0 traces deleted)");
      } else {
        showToast("Storage is within retention limits");
      }
    } catch (_) {
      showToast("Storage cleanup failed (network error)");
    } finally {
      state.storageCleaning = false;
      if (els.btnStorageClean) {
        els.btnStorageClean.disabled = false;
        els.btnStorageClean.textContent = "Clean";
      }
    }
  }

  function updatePinTraceUI() {
    if (!els.btnPinTrace) return;
    const pinned = Boolean(state.detail && state.detail.summary && state.detail.summary.pinned);
    els.btnPinTrace.textContent = pinned ? "Pinned" : "Pin";
    els.btnPinTrace.classList.toggle("btn-pinned", pinned);
    els.btnPinTrace.title = pinned
      ? "Trace is pinned (protected from auto-cleanup and Clear). Click to unpin."
      : "Pin this trace to protect it from auto-cleanup and Clear";
  }

  async function togglePinTrace(traceId, desiredPinned) {
    if (!traceId) return;
    const method = desiredPinned ? "POST" : "DELETE";
    try {
      const resp = await fetch(`/api/traces/${traceId}/pin`, { method });
      if (!resp.ok) {
        showToast(`Failed to ${desiredPinned ? "pin" : "unpin"} trace #${traceId} (HTTP ${resp.status})`);
        return;
      }
      const res = await resp.json();
      const nextPinned = Boolean(res.pinned);
      for (const t of state.traces) {
        if (t.id === traceId) t.pinned = nextPinned;
      }
      for (const t of state.pendingLiveTraces) {
        if (t.id === traceId) t.pinned = nextPinned;
      }
      if (state.detail && state.detail.summary && state.detail.summary.id === traceId) {
        state.detail.summary.pinned = nextPinned;
        updatePinTraceUI();
      }
      renderTraceList();
      fetchStorage();
      showToast(
        nextPinned
          ? `Pinned trace #${traceId} (protected from cleanup)`
          : `Unpinned trace #${traceId}`
      );
    } catch (_) {
      showToast(`Failed to ${desiredPinned ? "pin" : "unpin"} trace #${traceId}`);
    }
  }

  // ---- Sidebar Trace List & Quick Filters ----

  function computeSlowThresholdNs(list) {
    if (list.length === 0) return 50_000_000;
    const durs = list.map((t) => t.duration_ns || 0).sort((a, b) => a - b);
    const median = durs[Math.floor(durs.length / 2)];
    return Math.max(10_000_000, median * 2);
  }

  function getUriFilteredTraces() {
    const uriFilter = els.filterUri.value.trim().toLowerCase();
    if (!uriFilter) return state.traces;
    return state.traces.filter((t) => (t.uri || "").toLowerCase().includes(uriFilter));
  }

  function getFilteredTraces() {
    const list = getUriFilteredTraces();
    const slowThr = computeSlowThresholdNs(list);
    if (state.quickFilter === "pinned") {
      return list.filter((t) => Boolean(t.pinned));
    }
    if (state.quickFilter === "triggered") {
      return list.filter((t) => (t.trigger_flags || 0) !== 0);
    }
    if (state.quickFilter === "errors") {
      return list.filter((t) => (t.error_count || 0) > 0);
    }
    if (state.quickFilter === "n1") {
      return list.filter((t) => (t.n_plus_one_count || 0) > 0);
    }
    if (state.quickFilter === "sql") {
      return list.filter((t) => (t.query_count || 0) > 0);
    }
    if (state.quickFilter === "http") {
      return list.filter((t) => (t.http_count || 0) > 0);
    }
    if (state.quickFilter === "redis") {
      return list.filter((t) => (t.redis_count || 0) > 0);
    }
    if (state.quickFilter === "slow") {
      return list.filter((t) => (t.duration_ns || 0) >= slowThr);
    }
    if (state.quickFilter === "incomplete") {
      return list.filter((t) => Boolean(t.incomplete));
    }
    return list;
  }

  function updateQuickFilterCounts() {
    const list = getUriFilteredTraces();
    const slowThr = computeSlowThresholdNs(list);
    const uriFilterActive = Boolean(els.filterUri.value.trim());
    const localPinned = list.filter((t) => Boolean(t.pinned)).length;
    const serverPinned =
      !uriFilterActive && state.storage && state.storage.metrics
        ? Number(state.storage.metrics.pinned_count) || 0
        : 0;
    const counts = {
      all: list.length,
      pinned: Math.max(localPinned, serverPinned),
      triggered: list.filter((t) => (t.trigger_flags || 0) !== 0).length,
      errors: list.filter((t) => (t.error_count || 0) > 0).length,
      n1: list.filter((t) => (t.n_plus_one_count || 0) > 0).length,
      sql: list.filter((t) => (t.query_count || 0) > 0).length,
      http: list.filter((t) => (t.http_count || 0) > 0).length,
      redis: list.filter((t) => (t.redis_count || 0) > 0).length,
      slow: list.filter((t) => (t.duration_ns || 0) >= slowThr).length,
      incomplete: list.filter((t) => Boolean(t.incomplete)).length,
    };
    const labels = {
      all: "All",
      pinned: "Pinned",
      triggered: "Triggered",
      errors: "Errors",
      n1: "N+1",
      sql: "SQL",
      http: "HTTP",
      redis: "Redis",
      slow: "Slow",
      incomplete: "Incomplete",
    };
    els.quickFilters.querySelectorAll(".chip").forEach((btn) => {
      const k = btn.dataset.qfilter;
      const c = counts[k] || 0;
      btn.textContent = k === "all" || c === 0 ? labels[k] : `${labels[k]} (${c})`;
      btn.classList.toggle("active", state.quickFilter === k);
      if (k === "slow") {
        btn.title = `Duration >= ${fmtDur(slowThr)} (max(10ms, 2x median))`;
      }
    });
  }

  function clearBaselineState() {
    cancelBaselineHydration();
    if (state.compareAbort) {
      state.compareAbort.abort();
      state.compareAbort = null;
    }
    ++state.compareSeq;
    state.baseline = null;
    state.compareData = null;
    state.compareError = "";
    state.compareLoading = false;
    state.dirtyTabs.compare = true;
  }

  function clearDetailState() {
    if (state.distributedAbort) state.distributedAbort.abort();
    state.distributedAbort = null;
    ++state.distributedSeq;
    state.distributedData = null;
    state.distributedTraceId = "";
    state.distributedError = "";
    state.distributedLoading = false;
    updateDistributedBadge();
    if (state.activeAbort) {
      state.activeAbort.abort();
      state.activeAbort = null;
    }
    if (state.compareAbort) {
      state.compareAbort.abort();
      state.compareAbort = null;
    }
    if (state.diagnosisAbort) {
      state.diagnosisAbort.abort();
      state.diagnosisAbort = null;
    }
    ++state.requestSeq;
    ++state.compareSeq;
    ++state.diagnosisSeq;
    state.selectedId = null;
    state.detail = null;
    state.compareData = null;
    state.compareError = "";
    state.compareLoading = false;
    state.diagnosisData = null;
    state.diagnosisError = "";
    state.diagnosisLoading = false;
    updateInsightsBadge();
    state.nodesById.clear();
    state.parentById.clear();
    state.aggLayouts = emptyAggLayouts();
    state.symbolMemBreakdown.clear();
    state.visibleTreeRows = [];
    els.emptyState.innerHTML =
      '<p>Select a request on the left or execute a PHP request with <code>inspector.enabled=1</code>.</p>' +
      '<p class="muted hint-line">Press <kbd>?</kbd> for shortcuts · <kbd>B</kbd> to toggle sidebar.</p>';
    renderDetail();
  }

  async function reconcileSelectedAndBaseline(verifyMissing) {
    const listSeq = state.listSeq;
    if (state.selectedId !== null) {
      const selId = state.selectedId;
      const inList = state.traces.find((t) => t.id === selId);
      if (inList) {
        if (state.detail && state.detail.summary && state.detail.summary.id === selId) {
          state.detail.summary.pinned = Boolean(inList.pinned);
          updatePinTraceUI();
        }
      } else if (verifyMissing) {
        try {
          const r = await fetch(`/api/traces/${selId}`);
          if (state.selectedId === selId) {
            if (r.status === 404) {
              if (state.baseline && state.baseline.id === selId) {
                clearBaselineState();
              }
              if (state.traces.length > 0) {
                selectTrace(state.traces[0].id);
              } else {
                clearDetailState();
              }
            } else if (r.ok) {
              const fresh = await r.json();
              if (listSeq === state.listSeq && state.detail?.summary?.id === selId && fresh.summary) {
                state.detail.summary.pinned = Boolean(fresh.summary.pinned);
                updatePinTraceUI();
              }
            }
          }
        } catch (_) {
          // Ignore transient network errors.
        }
      }
    }

    if (state.baseline && verifyMissing) {
      const baseId = state.baseline.id;
      const inList = state.traces.some((t) => t.id === baseId);
      if (!inList) {
        try {
          const r = await fetch(`/api/traces/${baseId}`);
          if (r.status === 404 && state.baseline && state.baseline.id === baseId) {
            clearBaselineState();
            renderTraceList();
            renderDetail();
            renderActiveTab();
          }
        } catch (_) {
          // Ignore transient network errors.
        }
      }
    }
  }

  async function fetchTraces(forceRefresh = false, verifyMissing = false) {
    if (state.listAbort) {
      state.listAbort.abort();
    }
    const controller = new AbortController();
    state.listAbort = controller;
    const seq = ++state.listSeq;

    const uri = els.filterUri.value.trim();
    const qs = new URLSearchParams({ limit: "100" });
    if (uri) qs.set("uri", uri);
    if (state.quickFilter === "pinned") qs.set("pinned", "1");
    if (state.quickFilter === "triggered") qs.set("triggered", "1");
    if (state.quickFilter === "errors") qs.set("errors", "1");
    if (state.quickFilter === "redis") qs.set("redis", "1");

    try {
      const resp = await fetch(`/api/traces?${qs.toString()}`, { signal: controller.signal });
      if (seq !== state.listSeq) return;
      if (!resp.ok) return;
      const data = await resp.json();
      if (seq !== state.listSeq) return;
      state.traces = data.traces || [];
      if (!state.livePaused || forceRefresh) {
        state.pendingLiveTraces = [];
        state.liveNeedsResync = false;
        updatePauseButton();
      }
      renderTraceList();
      if (state.selectedId === null && state.traces.length > 0) {
        selectTrace(state.traces[0].id);
      }
      await reconcileSelectedAndBaseline(forceRefresh || verifyMissing);
    } catch (err) {
      if (err && err.name === "AbortError") return;
    } finally {
      if (state.listAbort === controller) state.listAbort = null;
    }
  }

  function renderTriggerBadgesHtml(reasons, compact = false) {
    if (!Array.isArray(reasons) || reasons.length === 0) return "";
    return reasons
      .map((r) => {
        if (r === "manual") {
          return '<span class="badge badge-trig-manual" title="Triggered on-demand">manual</span>';
        }
        if (r === "slow") {
          return '<span class="badge badge-warn" title="Triggered by slow threshold">slow</span>';
        }
        if (r === "memory") {
          return '<span class="badge badge-warn" title="Triggered by memory threshold">mem</span>';
        }
        if (r === "error") {
          return compact
            ? ""
            : '<span class="badge badge-err" title="Triggered by error">error</span>';
        }
        if (r === "n_plus_one") {
          return compact
            ? ""
            : '<span class="badge badge-err" title="Triggered by SQL N+1">n+1</span>';
        }
        if (r === "sampled") {
          return '<span class="badge badge-trig-sampled" title="Selected by head sampling">sampled</span>';
        }
        if (r === "propagated") {
          return '<span class="badge badge-trig-prop" title="Triggered via incoming W3C traceparent sampled flag">prop</span>';
        }
        return "";
      })
      .filter(Boolean)
      .join(" ");
  }

  function syncCompareBaselineDropdown() {
    const sel = els.compareRoot.querySelector("select[data-compare-pick-base]");
    if (!sel || !state.detail) return;
    const excludeId = state.detail.summary.id;
    const selectedId =
      state.baseline && state.baseline.id !== excludeId ? state.baseline.id : null;
    sel.innerHTML = buildBaselineOptionsHtml(excludeId, selectedId);
  }

  function renderTraceList() {
    updateQuickFilterCounts();
    const visible = getFilteredTraces();
    els.reqCount.textContent =
      visible.length === state.traces.length
        ? String(state.traces.length)
        : `${visible.length} / ${state.traces.length}`;

    if (visible.length === 0) {
      els.traceList.innerHTML =
        state.traces.length === 0
          ? '<div class="empty-state">No traces yet.</div>'
          : '<div class="empty-state">No requests match this filter.</div>';
      syncCompareBaselineDropdown();
      return;
    }

    let maxDur = 1;
    for (const t of visible) {
      if (t.duration_ns > maxDur) maxDur = t.duration_ns;
    }

    els.traceList.innerHTML = visible
      .map((t) => {
        const active = t.id === state.selectedId ? " active" : "";
        const warn = t.incomplete ? ' <span class="badge badge-warn">incomplete</span>' : "";
        const sqlTag = t.query_count > 0 ? ` · ${t.query_count} SQL` : "";
        const httpTag = t.http_count > 0 ? ` · ${t.http_count} HTTP` : "";
        const redisTag = (t.redis_count || 0) > 0 ? ` · ${t.redis_count} Redis` : "";
        const n1Badge = t.n_plus_one_count > 0 ? ' <span class="badge badge-err">N+1</span>' : "";
        const httpErrBadge = t.http_errors > 0 ? ' <span class="badge badge-err">HTTP err</span>' : "";
        const redisErrBadge = (t.redis_errors || 0) > 0 ? ' <span class="badge badge-err">Redis err</span>' : "";
        const phpErrBadge =
          (t.uncaught_count || 0) > 0
            ? ' <span class="badge badge-err">UNCAUGHT</span>'
            : (t.error_count || 0) > 0
              ? ` <span class="badge badge-warn">${t.error_count} err</span>`
              : "";
        const baseBadge =
          state.baseline && state.baseline.id === t.id
            ? ' <span class="badge badge-accent">base</span>'
            : "";
        const trigBadges = renderTriggerBadgesHtml(t.trigger_reasons, true);
        const trigHtml = trigBadges ? ` ${trigBadges}` : "";
        const svcHtml = t.service_name
          ? ` <span class="badge badge-svc" title="Service: ${esc(t.service_name)}">${esc(t.service_name)}</span>`
          : "";
        const pctNum = clamp((t.duration_ns * 100) / maxDur, 2, 100);
        const barCls =
          t.n_plus_one_count > 0 ||
          t.http_errors > 0 ||
          (t.redis_errors || 0) > 0 ||
          (t.uncaught_count || 0) > 0 ||
          pctNum >= 85
            ? "trace-dur-bar err"
            : (t.error_count || 0) > 0 || pctNum >= 55
              ? "trace-dur-bar warn"
              : "trace-dur-bar";

        const pinBtnCls = t.pinned ? "trace-pin-btn pinned" : "trace-pin-btn";
        const pinLabel = t.pinned ? "PIN" : "pin";
        const pinTitle = t.pinned
          ? "Pinned (protected from cleanup). Click to unpin."
          : "Pin trace to protect from cleanup";

        return `
          <div class="trace-item${active}" data-id="${t.id}">
            <div class="trace-row-top">
              <span class="method-tag">${esc(t.method)}</span>
              <span class="uri-text" title="${esc(t.uri)}">${esc(t.uri)}</span>
              ${svcHtml}${baseBadge}${trigHtml}
              <button class="${pinBtnCls}" data-pin-id="${t.id}" data-pinned="${t.pinned ? "1" : "0"}" title="${pinTitle}">${pinLabel}</button>
            </div>
            <div class="trace-row-sub">
              <span>${fmtMs(t.duration_ns)} ms · ${fmtMem(t.peak_memory_bytes)}${sqlTag}${httpTag}${redisTag}</span>
              <span>${t.total_calls} calls${phpErrBadge}${n1Badge}${httpErrBadge}${redisErrBadge}${warn}</span>
            </div>
            <div class="${barCls}" style="width:${pctNum.toFixed(1)}%"></div>
          </div>`;
      })
      .join("");

    syncCompareBaselineDropdown();
  }

  // ---- Geometry Precomputation (Chronological + Left-Heavy Aggregated Flame) ----

  function layoutAggMetric(virtualRoot, metric) {
    const isGrowth = metric === "mem_growth";
    const isReleased = metric === "mem_released";
    const getWeight = (a) =>
      isGrowth ? a.subtreeGrowth : isReleased ? a.subtreeReleased : Math.max(1, a.totalWallNs);
    const getSelf = (a) => (isGrowth ? a.selfGrowth : isReleased ? a.selfReleased : a.totalSelfNs);
    const include = (a) => (!isGrowth && !isReleased) || getWeight(a) > 0;

    const nodes = [];
    const byId = new Map();
    let maxDepth = 0;
    let maxSelf = 1;

    const roots = virtualRoot.children.filter(include);
    roots.sort((a, b) => getWeight(b) - getWeight(a));

    let rootCursor = 0;
    const stack = [];
    for (const r of roots) {
      const w = getWeight(r);
      const view = {
        ...r,
        metric,
        weight: w,
        selfWeight: getSelf(r),
        startNs: rootCursor,
        endNs: rootCursor + w,
      };
      rootCursor += w;
      nodes.push(view);
      byId.set(view.id, view);
      stack.push(view);
    }

    while (stack.length > 0) {
      const cur = stack.pop();
      if (cur.depth > maxDepth) maxDepth = cur.depth;
      if (cur.selfWeight > maxSelf) maxSelf = cur.selfWeight;
      if (!cur.children || cur.children.length === 0) continue;

      const kids = cur.children.filter(include);
      if (kids.length === 0) continue;
      kids.sort((a, b) => getWeight(b) - getWeight(a));

      let childCursor = cur.startNs;
      for (const ch of kids) {
        const avail = Math.max(0, cur.endNs - childCursor);
        const w = Math.min(avail, getWeight(ch));
        if (w <= 0) continue;
        const view = {
          ...ch,
          metric,
          weight: w,
          selfWeight: getSelf(ch),
          startNs: childCursor,
          endNs: childCursor + w,
        };
        childCursor += w;
        nodes.push(view);
        byId.set(view.id, view);
        stack.push(view);
      }
    }

    return {
      nodes,
      byId,
      totalWeight: rootCursor,
      maxDepth,
      maxSelf,
    };
  }

  function buildAggregatedFlame(detail) {
    const hasMemory = Boolean(detail.analysis && detail.analysis.has_memory);
    const virtualRoot = {
      id: -1,
      childrenMap: new Map(),
      children: [],
    };
    let nextId = 1;
    const allAgg = [];

    // Iterative traversal to safely merge even deep recursive stacks.
    const stack = [];
    const roots = detail.root_nodes || [];
    for (let i = roots.length - 1; i >= 0; i--) {
      stack.push({ origId: roots[i], parentAgg: virtualRoot, depth: 0 });
    }

    while (stack.length > 0) {
      const { origId, parentAgg, depth } = stack.pop();
      const orig = state.nodesById.get(origId);
      if (!orig) continue;

      let agg = parentAgg.childrenMap.get(orig.symbol_id);
      if (!agg) {
        agg = {
          id: nextId++,
          symbol_id: orig.symbol_id,
          depth,
          parentId: parentAgg.id === -1 ? null : parentAgg.id,
          totalWallNs: 0,
          totalActiveNs: 0,
          totalSelfNs: 0,
          callCount: 0,
          flags: 0,
          unclosed: false,
          hasMemory,
          netMemSigned: 0,
          selfMemSigned: 0,
          selfGrowth: 0,
          selfReleased: 0,
          subtreeGrowth: 0,
          subtreeReleased: 0,
          childrenMap: new Map(),
          children: [],
        };
        parentAgg.childrenMap.set(orig.symbol_id, agg);
        parentAgg.children.push(agg);
        allAgg.push(agg);
      }

      agg.totalWallNs += Math.max(0, orig.wall_ns || 0);
      agg.totalActiveNs += Math.max(0, orig.active_ns || 0);
      agg.totalSelfNs += Math.max(0, orig.observed_self_ns || 0);
      agg.callCount += 1;
      agg.flags |= orig.flags || 0;
      if (orig.unclosed) agg.unclosed = true;

      if (hasMemory) {
        const netB = orig.net_memory_bytes || 0;
        const selfB = orig.self_memory_bytes || 0;
        agg.netMemSigned += netB;
        agg.selfMemSigned += selfB;
        if (selfB > 0) {
          agg.selfGrowth += selfB;
        } else if (selfB < 0) {
          agg.selfReleased += -selfB;
        }
      }

      if (orig.children && orig.children.length > 0) {
        for (let i = orig.children.length - 1; i >= 0; i--) {
          stack.push({ origId: orig.children[i], parentAgg: agg, depth: depth + 1 });
        }
      }
    }

    // Bottom-up post-order sum of signed self memory (positive growth and negative released separately)
    // so parent widths never cancel across siblings or double-count across recursion.
    for (let i = allAgg.length - 1; i >= 0; i--) {
      const agg = allAgg[i];
      let sg = agg.selfGrowth;
      let sr = agg.selfReleased;
      for (let c = 0; c < agg.children.length; c++) {
        sg += agg.children[c].subtreeGrowth;
        sr += agg.children[c].subtreeReleased;
      }
      agg.subtreeGrowth = sg;
      agg.subtreeReleased = sr;
    }

    state.aggLayouts = {
      time: layoutAggMetric(virtualRoot, "time"),
      mem_growth: hasMemory
        ? layoutAggMetric(virtualRoot, "mem_growth")
        : { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
      mem_released: hasMemory
        ? layoutAggMetric(virtualRoot, "mem_released")
        : { nodes: [], byId: new Map(), totalWeight: 0, maxDepth: 0, maxSelf: 1 },
    };
  }

  function precomputeTraceGeometry(detail) {
    state.nodesById = new Map();
    state.parentById = new Map();
    state.symbolMemBreakdown = new Map();
    const hasMemory = Boolean(detail.analysis && detail.analysis.has_memory);
    let maxSelf = 1;
    const fiberMaxDepth = new Map();

    for (const n of detail.nodes) {
      state.nodesById.set(n.id, n);
      if (n.observed_self_ns > maxSelf) maxSelf = n.observed_self_ns;
      if (hasMemory) {
        let entry = state.symbolMemBreakdown.get(n.symbol_id);
        if (!entry) {
          entry = { growth: 0, released: 0 };
          state.symbolMemBreakdown.set(n.symbol_id, entry);
        }
        const sm = n.self_memory_bytes || 0;
        if (sm > 0) entry.growth += sm;
        else if (sm < 0) entry.released += -sm;
      }
      const prevD = fiberMaxDepth.get(n.fiber_id);
      if (prevD === undefined || n.depth > prevD) {
        fiberMaxDepth.set(n.fiber_id, n.depth);
      }
      if (n.children) {
        for (const cid of n.children) {
          state.parentById.set(cid, n.id);
        }
      }
    }

    state.maxSelfNs = maxSelf;
    const fids = Array.from(fiberMaxDepth.keys()).sort((a, b) => a - b);
    if (fids.length === 0) {
      fids.push(0);
      fiberMaxDepth.set(0, 0);
    }
    state.fiberIds = fids;
    state.fiberRowOffset = new Map();
    let rows = 0;
    for (const fid of fids) {
      state.fiberRowOffset.set(fid, rows);
      rows += (fiberMaxDepth.get(fid) || 0) + 2;
    }
    state.baseTotalRows = rows;

    buildAggregatedFlame(detail);
  }

  async function selectTrace(id) {
    if (state.activeAbort) {
      state.activeAbort.abort();
    }
    if (state.compareAbort) {
      state.compareAbort.abort();
      state.compareAbort = null;
    }
    if (state.diagnosisAbort) {
      state.diagnosisAbort.abort();
      state.diagnosisAbort = null;
    }
    if (state.distributedAbort) {
      state.distributedAbort.abort();
      state.distributedAbort = null;
    }
    cancelZoomAnim();
    const controller = new AbortController();
    state.activeAbort = controller;
    const seq = ++state.requestSeq;
    ++state.compareSeq;
    ++state.diagnosisSeq;
    ++state.distributedSeq;

    state.selectedId = id;
    state.pendingDetailPin = null;
    state.detail = null;
    state.compareData = null;
    state.compareError = "";
    state.compareLoading = false;
    state.diagnosisData = null;
    state.diagnosisError = "";
    state.diagnosisLoading = false;
    state.distributedData = null;
    state.distributedTraceId = "";
    state.distributedError = "";
    state.distributedLoading = false;
    updateDistributedBadge();
    state.insightsCategoryFilter = "all";
    state.insightsSeverityFilter = "all";
    state.compareInsightFilter = "all";
    state.redisFilter = "all";
    state.highlightedQueryIndices.clear();
    state.highlightedHttpIndices.clear();
    state.highlightedHotspotSymbolIds.clear();
    state.highlightedErrorIndices.clear();
    state.highlightedRedisIndices.clear();
    updateInsightsBadge();
    els.btnPerfetto.removeAttribute("href");
    els.btnPerfetto.classList.add("disabled");
    els.dUri.textContent = `Loading trace #${id}...`;
    els.dMeta.textContent = "Fetching trace detail...";
    if (state.activeTab === "compare") {
      els.compareRoot.innerHTML = `<div class="compare-empty">Loading trace #${esc(id)}...</div>`;
    }
    els.insightsRoot.innerHTML = `<div class="compare-empty">Loading trace #${esc(id)}...</div>`;
    renderTraceList();

    try {
      const resp = await fetch(`/api/traces/${id}`, { signal: controller.signal });
      if (seq !== state.requestSeq || state.selectedId !== id) return;
      if (!resp.ok) {
        state.detail = null;
        state.nodesById.clear();
        state.parentById.clear();
        state.aggLayouts = emptyAggLayouts();
        state.symbolMemBreakdown.clear();
        state.visibleTreeRows = [];
        els.emptyState.innerHTML = `<p>Trace #${esc(id)} could not be loaded (HTTP ${resp.status}).</p>`;
        renderDetail();
        return;
      }
      const detail = await resp.json();
      if (seq !== state.requestSeq || state.selectedId !== id) return;

      if (state.pendingDetailPin !== null) detail.summary.pinned = state.pendingDetailPin;
      state.detail = detail;
      els.btnPerfetto.classList.remove("disabled");
      precomputeTraceGeometry(detail);
      applyViewModeUI();
      state.zoomStartNs = 0;
      state.zoomEndNs = activeTotalDurNs();
      state.selectedSpan = null;
      state.hoveredRect = null;
      state.hoverX = null;
      state.rangeSelect = null;
      state.expandedNodes = new Set();
      state.visibleTreeRows = [];
      state.highlightedTreeNodeId = null;
      state.minimapCacheKey = "";
      state.compareData = null;
      state.compareError = "";
      state.diagnosisData = null;
      state.diagnosisError = "";
      state.diagnosisLoading = false;
      state.dirtyTabs = {
        flame: true,
        database: true,
        hotspots: true,
        tree: true,
        compare: true,
        network: true,
        insights: true,
        errors: true,
        redis: true,
        distributed: true,
      };

      recomputeFlameSearch();
      loadDiagnosis(id);
      if (detail.summary && detail.summary.trace_id) {
        loadDistributed(detail.summary.trace_id);
      } else {
        updateDistributedBadge();
      }
      renderDetail();
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq === state.requestSeq && state.selectedId === id) {
        state.detail = null;
        state.nodesById.clear();
        state.parentById.clear();
        state.aggLayouts = emptyAggLayouts();
        state.symbolMemBreakdown.clear();
        state.visibleTreeRows = [];
        els.emptyState.innerHTML = `<p>Failed to load trace #${esc(id)}.</p>`;
        renderDetail();
      }
    }
  }

  function renderActiveTab() {
    if (!state.detail) return;
    if (state.activeTab === "flame") {
      if (state.dirtyTabs.flame) {
        renderFlameGraph();
        renderSpanInspector();
        state.dirtyTabs.flame = false;
      }
    } else if (state.activeTab === "database") {
      if (state.dirtyTabs.database) {
        renderDatabase();
        state.dirtyTabs.database = false;
      }
    } else if (state.activeTab === "hotspots") {
      if (state.dirtyTabs.hotspots) {
        renderHotspots();
        state.dirtyTabs.hotspots = false;
      }
    } else if (state.activeTab === "tree") {
      if (state.dirtyTabs.tree) {
        rebuildVisibleTreeRows();
        renderTreeViewport();
        state.dirtyTabs.tree = false;
      }
    } else if (state.activeTab === "compare") {
      if (state.dirtyTabs.compare || state.compareError) {
        loadAndRenderCompare();
        state.dirtyTabs.compare = false;
      }
    } else if (state.activeTab === "network") {
      if (state.dirtyTabs.network) {
        renderNetwork();
        state.dirtyTabs.network = false;
      }
    } else if (state.activeTab === "insights") {
      if (state.dirtyTabs.insights) {
        renderInsights();
        state.dirtyTabs.insights = false;
      }
    } else if (state.activeTab === "errors") {
      if (state.dirtyTabs.errors) {
        renderErrors();
        state.dirtyTabs.errors = false;
      }
    } else if (state.activeTab === "redis") {
      if (state.dirtyTabs.redis) {
        renderRedis();
        state.dirtyTabs.redis = false;
      }
    } else if (state.activeTab === "distributed") {
      if (state.dirtyTabs.distributed) {
        renderDistributed();
        state.dirtyTabs.distributed = false;
      }
    }
  }

  function activateTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
    renderActiveTab();
  }

  function syncMainViewVisibility() {
    if (els.btnToggleTrends) {
      els.btnToggleTrends.classList.toggle("btn-primary", state.trendsOpen);
    }
    if (state.trendsOpen) {
      if (els.trendsView) els.trendsView.classList.remove("hidden");
      els.emptyState.classList.add("hidden");
      els.traceView.classList.add("hidden");
      return;
    }
    if (els.trendsView) els.trendsView.classList.add("hidden");
    if (state.detail) {
      els.emptyState.classList.add("hidden");
      els.traceView.classList.remove("hidden");
    } else {
      els.emptyState.classList.remove("hidden");
      els.traceView.classList.add("hidden");
    }
  }

  function renderDetail() {
    const d = state.detail;
    updateBaselineUI();
    updatePinTraceUI();
    syncMainViewVisibility();
    if (!d) {
      return;
    }

    const s = d.summary;
    const a = d.analysis;
    els.dMethod.textContent = s.method;
    els.dUri.textContent = s.uri;
    const trigSummary =
      Array.isArray(s.trigger_reasons) && s.trigger_reasons.length > 0
        ? ` · trigger=${s.trigger_reasons.join(",")}`
        : "";
    const svcSummary = s.service_name ? ` · service=${s.service_name}` : "";
    const tidSummary = s.trace_id ? ` · trace=${s.trace_id.slice(0, 8)}...` : "";
    els.dMeta.textContent =
      `#${s.id} · pid=${s.pid} · mode=${s.mode} · events=${s.event_count} (dropped=${s.dropped_events}) · fiber_switches=${a.fiber_switches}${svcSummary}${tidSummary}${trigSummary}`;
    els.btnPerfetto.href = `/api/traces/${s.id}/chrome-trace`;

    const statusBadge = a.incomplete
      ? '<span class="badge badge-warn">incomplete</span>'
      : '<span class="badge badge-ok">complete</span>';

    const queries = d.queries || [];
    const queryErrors = queries.reduce((acc, q) => acc + (q.error ? 1 : 0), 0);

    els.tabDbBadge.textContent = String(a.total_queries || 0);
    els.tabDbBadge.className =
      a.n_plus_one_groups > 0 || queryErrors > 0
        ? "badge badge-err"
        : a.duplicate_queries > 0
          ? "badge badge-warn"
          : a.total_queries > 0
            ? "badge badge-ok"
            : "badge badge-muted";

    const httpReqs = d.http_requests || [];
    const httpCount = a.total_http_requests || httpReqs.length || 0;
    const httpErrs = a.http_errors || 0;
    const httpRep = a.repeated_http_groups || 0;
    els.tabNetBadge.textContent = String(httpCount);
    els.tabNetBadge.className =
      httpErrs > 0
        ? "badge badge-err"
        : httpRep > 0
          ? "badge badge-warn"
          : httpCount > 0
            ? "badge badge-ok"
            : "badge badge-muted";

    const hasErrCapture = a.has_error_capture !== false;
    const errList = d.errors || [];
    const errTotal = a.total_errors || errList.length || 0;
    const errUncaught = a.uncaught_count || 0;
    const errFatal = a.fatal_error_count || 0;
    const errSupp = a.suppressed_error_count || 0;
    const errActive = Math.max(0, errTotal - errSupp);
    if (els.tabErrBadge) {
      els.tabErrBadge.textContent = hasErrCapture ? String(errTotal) : "N/A";
      els.tabErrBadge.className = !hasErrCapture
        ? "badge badge-muted"
        : errUncaught > 0 || errFatal > 0
          ? "badge badge-err"
          : errActive > 0
            ? "badge badge-warn"
            : "badge badge-muted";
    }

    const hasRedisCapture = a.has_redis_capture !== false;
    const redisCmds = d.redis_commands || [];
    const redisTotal = a.total_redis_commands || redisCmds.length || 0;
    const redisErrs = a.redis_errors || 0;
    const redisRep = a.repeated_redis_groups || 0;
    const redisSlow = a.slow_redis_commands || 0;
    if (els.tabRedisBadge) {
      els.tabRedisBadge.textContent = hasRedisCapture ? String(redisTotal) : "N/A";
      els.tabRedisBadge.className = !hasRedisCapture
        ? "badge badge-muted"
        : redisErrs > 0
          ? "badge badge-err"
          : redisRep > 0 || redisSlow > 0
            ? "badge badge-warn"
            : redisTotal > 0
              ? "badge badge-ok"
              : "badge badge-muted";
    }

    const sqlKpi =
      a.total_queries > 0
        ? `${a.total_queries} (${fmtMs(a.total_query_ns)} ms)`
        : "0";

    const httpKpiExtra = [];
    if (httpErrs > 0) httpKpiExtra.push(`<span class="badge badge-err">${httpErrs} err</span>`);
    if (httpRep > 0) httpKpiExtra.push(`<span class="badge badge-warn">${httpRep} rep</span>`);
    const httpKpi =
      httpCount > 0
        ? `${httpCount} (${fmtDur(a.total_http_ns || 0)})${httpKpiExtra.length ? " " + httpKpiExtra.join(" ") : ""}`
        : "0";

    const healthBadges = [];
    if (a.n_plus_one_groups > 0) {
      healthBadges.push(`<span class="badge badge-err">${a.n_plus_one_groups} N+1</span>`);
    }
    if (queryErrors > 0) {
      healthBadges.push(
        `<span class="badge badge-err">${queryErrors} ${queryErrors === 1 ? "error" : "errors"}</span>`
      );
    }
    if (a.duplicate_queries > 0 && a.n_plus_one_groups === 0) {
      healthBadges.push(`<span class="badge badge-warn">${a.duplicate_queries} dup</span>`);
    }
    const sqlHealthKpi =
      healthBadges.length > 0
        ? `<span class="kpi-badges">${healthBadges.join(" ")}</span>`
        : '<span class="badge badge-ok">clean</span>';

    const base =
      state.baseline && state.baseline.summary_loaded !== false && state.baseline.id !== s.id
        ? state.baseline
        : null;
    const durDelta = base
      ? formatDeltaHtml(s.duration_ns - base.duration_ns, (v) => `${fmtMs(v)} ms`, base.duration_ns)
      : "";
    const memDelta = base
      ? formatDeltaHtml(
          s.peak_memory_bytes - base.peak_memory_bytes,
          (v) => fmtMem(v),
          base.peak_memory_bytes
        )
      : "";
    const callDelta = base
      ? formatDeltaHtml(a.total_calls - base.total_calls, (v) => String(v), base.total_calls)
      : "";
    const sqlDelta = base
      ? formatDeltaHtml(
          (a.total_queries || 0) - base.total_queries,
          (v) => `${v} SQL`,
          base.total_queries
        )
      : "";
    const httpDelta = base
      ? formatDeltaHtml(
          httpCount - (base.total_http_requests || 0),
          (v) => `${v} HTTP`,
          base.total_http_requests || 0
        )
      : "";
    const healthDiff = base
      ? (a.n_plus_one_groups || 0) + queryErrors - (base.n_plus_one_groups + base.query_errors)
      : 0;
    const healthDelta = base
      ? healthDiff === 0
        ? '<div class="kpi-delta neutral">±0 N+1/err</div>'
        : formatDeltaHtml(healthDiff, (v) => `${v} N+1/err`, base.n_plus_one_groups + base.query_errors)
      : "";

    const netMemKpi = a.has_total_net_memory
      ? `<span class="${memSignClass(a.total_net_memory_bytes)}" title="Net Zend memory delta from RequestBegin to RequestEnd (observer timing)">${fmtSignedBytes(a.total_net_memory_bytes)}</span>`
      : a.has_memory
        ? '<span class="badge badge-warn" title="Trace truncated before RequestEnd; per-span memory deltas remain available">partial</span>'
        : '<span class="muted" title="Enable inspector.memory_enabled=1 to capture per-span memory deltas">N/A</span>';
    const netMemDelta =
      base && a.has_total_net_memory && base.has_total_net_memory && base.total_net_memory_bytes !== null
        ? formatDeltaHtml(
            a.total_net_memory_bytes - base.total_net_memory_bytes,
            (v) => fmtBytes(v),
            Math.abs(base.total_net_memory_bytes)
          )
        : "";

    const errKpiBadges = [];
    if (!hasErrCapture) {
      errKpiBadges.push(
        `<span class="badge badge-muted" title="Error capture requires .itrace v5+">N/A (v${a.trace_version || "?"})</span>`
      );
    } else {
      if (errUncaught > 0) errKpiBadges.push(`<span class="badge badge-err">${errUncaught} uncaught</span>`);
      if (errFatal > errUncaught) {
        errKpiBadges.push(`<span class="badge badge-err">${errFatal - errUncaught} fatal</span>`);
      }
      if (errActive > errFatal) {
        errKpiBadges.push(`<span class="badge badge-warn">${errActive - errFatal} warn/exc</span>`);
      }
      if (errSupp > 0 && errKpiBadges.length === 0) {
        errKpiBadges.push(`<span class="badge badge-muted">${errSupp} supp</span>`);
      }
    }
    const errKpi =
      errKpiBadges.length > 0
        ? `<span class="kpi-badges">${errKpiBadges.join(" ")}</span>`
        : '<span class="badge badge-ok">0</span>';
    const errComparable =
      Boolean(base) &&
      hasErrCapture &&
      !a.errors_truncated &&
      Boolean(base.err_loaded) &&
      base.has_error_capture === true &&
      !base.errors_truncated;
    const errDelta = errComparable
      ? formatDeltaHtml(
          errTotal - (base.total_errors || 0),
          (v) => `${v} err`,
          base.total_errors || 0
        )
      : "";

    const redisKpiExtra = [];
    if (redisErrs > 0) redisKpiExtra.push(`<span class="badge badge-err">${redisErrs} err</span>`);
    if (redisRep > 0) redisKpiExtra.push(`<span class="badge badge-warn">${redisRep} rep</span>`);
    const redisKpi = !hasRedisCapture
      ? `<span class="badge badge-muted" title="Redis capture requires .itrace v6+">N/A (v${a.trace_version || "?"})</span>`
      : redisTotal > 0
        ? `${redisTotal} (${fmtDur(a.total_redis_ns || 0)})${redisKpiExtra.length ? " " + redisKpiExtra.join(" ") : ""}`
        : "0";
    const redisComparable =
      Boolean(base) &&
      hasRedisCapture &&
      !a.redis_truncated &&
      Boolean(base.redis_loaded) &&
      base.has_redis_capture === true &&
      !base.redis_truncated;
    const redisDelta = redisComparable
      ? formatDeltaHtml(
          redisTotal - (base.total_redis || 0),
          (v) => `${v} cmd`,
          base.total_redis || 0
        )
      : "";

    els.kpiStrip.innerHTML = [
      ["Duration", `${fmtMs(s.duration_ns)} ms`, durDelta],
      ["Peak Memory", fmtMem(s.peak_memory_bytes), memDelta],
      ["Net Memory", netMemKpi, netMemDelta],
      ["Calls", String(a.total_calls), callDelta],
      ["SQL Queries", sqlKpi, sqlDelta],
      ["SQL Health", sqlHealthKpi, healthDelta],
      ["HTTP Outbound", httpKpi, httpDelta],
      ["Redis", redisKpi, redisDelta],
      ["Errors", errKpi, errDelta],
      ["Status", statusBadge, ""],
    ]
      .map(
        ([k, v, delta]) => `
        <div class="kpi">
          <div class="kpi-label">${k}</div>
          <div class="kpi-value">${v}</div>
          ${delta}
        </div>`
      )
      .join("");

    renderActiveTab();
  }

  // ---- Flame Graph Search & Highlight ----

  function mergeIntervalsTotalNs(intervals) {
    if (intervals.length === 0) return 0;
    const sorted = [...intervals].sort((a, b) => a[0] - b[0]);
    let total = 0;
    let curStart = sorted[0][0];
    let curEnd = sorted[0][1];
    for (let i = 1; i < sorted.length; i++) {
      const [s, e] = sorted[i];
      if (s <= curEnd) {
        if (e > curEnd) curEnd = e;
      } else {
        total += curEnd - curStart;
        curStart = s;
        curEnd = e;
      }
    }
    total += curEnd - curStart;
    return total;
  }

  function recomputeFlameSearch() {
    state.searchMatchNodes.clear();
    state.searchMatchQueries.clear();
    state.searchMatchHttp.clear();
    state.searchMatchRedis.clear();
    state.searchMatchAgg.clear();
    state.searchMatches = [];
    state.searchSummaryText = "";
    state.searchCursor = -1;

    const q = state.searchQuery.trim().toLowerCase();
    if (!q || !state.detail) {
      els.flameSearchInfo.classList.add("hidden");
      els.btnMatchPrev.classList.add("hidden");
      els.btnMatchNext.classList.add("hidden");
      return;
    }

    const d = state.detail;
    const intervals = [];
    const exact = state.searchExactTarget;

    const matchesSymbol = (sym) => {
      if (!sym) return false;
      if (exact) {
        if (sym.name !== exact.name) return false;
        if (exact.filename && sym.filename !== exact.filename) return false;
        return true;
      }
      return sym.name.toLowerCase().includes(q) || sym.filename.toLowerCase().includes(q);
    };

    if (state.viewMode === "flame") {
      const layout = activeAggLayout();
      for (const agg of layout.nodes) {
        const sym = d.symbols[String(agg.symbol_id)];
        if (matchesSymbol(sym)) {
          state.searchMatchAgg.add(agg.id);
          state.searchMatches.push({
            type: "agg",
            aggId: agg.id,
            startNs: agg.startNs,
            endNs: agg.endNs,
          });
          intervals.push([agg.startNs, agg.endNs]);
        }
      }
    } else {
      for (const n of d.nodes) {
        const sym = d.symbols[String(n.symbol_id)];
        if (matchesSymbol(sym)) {
          state.searchMatchNodes.add(n.id);
          const end = Math.max(n.end_ns, n.start_ns + 1);
          state.searchMatches.push({ type: "php", nodeId: n.id, startNs: n.start_ns, endNs: end });
          intervals.push([n.start_ns, end]);
        }
      }

      if (!exact) {
        const queries = d.queries || [];
        for (let i = 0; i < queries.length; i++) {
          const qr = queries[i];
          const hay = `${qr.driver || "pdo"} ${qr.op || ""} ${qr.sql} ${qr.fingerprint || ""} ${qr.origin_file || ""} ${qr.origin_func || ""}`.toLowerCase();
          if (hay.includes(q)) {
            state.searchMatchQueries.add(i);
            const end = qr.start_ns + Math.max(1, qr.duration_ns);
            state.searchMatches.push({ type: "sql", queryIdx: i, startNs: qr.start_ns, endNs: end });
            intervals.push([qr.start_ns, end]);
          }
        }
        const httpReqs = d.http_requests || [];
        for (let i = 0; i < httpReqs.length; i++) {
          const hr = httpReqs[i];
          const hay = `${hr.method} ${hr.host} ${hr.path} ${hr.status_code} ${hr.origin_file || ""} ${hr.origin_func || ""}`.toLowerCase();
          if (hay.includes(q)) {
            state.searchMatchHttp.add(i);
            const end = hr.start_ns + Math.max(1, hr.duration_ns);
            state.searchMatches.push({ type: "http", httpIdx: i, startNs: hr.start_ns, endNs: end });
            intervals.push([hr.start_ns, end]);
          }
        }
        const redisCmds = d.redis_commands || [];
        for (let i = 0; i < redisCmds.length; i++) {
          const rc = redisCmds[i];
          const hay = `${rc.client || ""} ${rc.command || ""} ${rc.key_pattern || ""} ${rc.host || ""} ${rc.origin_file || ""} ${rc.origin_func || ""}`.toLowerCase();
          if (hay.includes(q)) {
            state.searchMatchRedis.add(i);
            const end = rc.start_ns + Math.max(1, rc.duration_ns);
            state.searchMatches.push({ type: "redis", redisIdx: i, startNs: rc.start_ns, endNs: end });
            intervals.push([rc.start_ns, end]);
          }
        }
      }
    }

    state.searchMatches.sort((a, b) => a.startNs - b.startNs);

    const matchedVal = mergeIntervalsTotalNs(intervals);
    const totalVal = activeTotalDurNs();
    const pct = ((matchedVal * 100) / totalVal).toFixed(1);
    const effMetric = effectiveFlameMetric();

    if (state.searchMatches.length === 0) {
      els.flameSearchInfo.textContent = "0 matches";
      els.flameSearchInfo.classList.remove("hidden");
      els.btnMatchPrev.classList.add("hidden");
      els.btnMatchNext.classList.add("hidden");
    } else {
      state.searchSummaryText = isMemoryFlameMetric(effMetric)
        ? `${fmtBytes(matchedVal)} (${pct}%)`
        : `${fmtMs(matchedVal)} ms (${pct}%)`;
      els.flameSearchInfo.textContent =
        `${state.searchMatches.length} matches · ${state.searchSummaryText}`;
      els.flameSearchInfo.classList.remove("hidden");
      els.btnMatchPrev.classList.remove("hidden");
      els.btnMatchNext.classList.remove("hidden");
    }
  }

  function jumpToSearchMatch(delta) {
    const list = state.searchMatches;
    if (list.length === 0) return;
    if (state.searchCursor === -1) {
      state.searchCursor = delta >= 0 ? 0 : list.length - 1;
    } else {
      state.searchCursor = (state.searchCursor + delta + list.length) % list.length;
    }
    const m = list[state.searchCursor];
    if (m.type === "php") {
      state.selectedSpan = { type: "php", nodeId: m.nodeId };
    } else if (m.type === "sql") {
      state.selectedSpan = { type: "sql", queryIdx: m.queryIdx };
    } else if (m.type === "http") {
      state.selectedSpan = { type: "http", httpIdx: m.httpIdx };
    } else if (m.type === "redis") {
      state.selectedSpan = { type: "redis", redisIdx: m.redisIdx };
    } else {
      state.selectedSpan = { type: "agg", aggId: m.aggId };
    }
    state.rangeSelect = null;
    const dur = Math.max(1, m.endNs - m.startNs);
    const isMem = isMemoryFlameMetric(effectiveFlameMetric());
    const pad = isMem ? dur * 0.25 : Math.max(dur * 1.2, 20_000);
    const total = activeTotalDurNs();
    renderSpanInspector();
    zoomToSelectedSpan(Math.max(0, m.startNs - pad), Math.min(total, m.endNs + pad));
    els.flameSearchInfo.textContent =
      `${state.searchCursor + 1}/${list.length} · ${state.searchSummaryText}`;
  }

  function jumpToSymbolInTimeline(name, filename) {
    if (!state.detail) return;
    els.flameSearch.value = name;
    state.searchQuery = name;
    state.searchExactTarget = { name, filename: filename || "" };
    if (state.viewMode !== "timeline") {
      setViewMode("timeline");
    } else {
      recomputeFlameSearch();
    }
    state.dirtyTabs.flame = true;
    activateTab("flame");
    if (state.searchMatches.length > 0) {
      jumpToSearchMatch(1);
    }
  }

  function cancelZoomAnim() {
    if (state.zoomAnimRaf !== null) {
      cancelAnimationFrame(state.zoomAnimRaf);
      state.zoomAnimRaf = null;
    }
  }

  function clampViewport(startNs, endNs) {
    const total = activeTotalDurNs();
    const minSpan = isMemoryFlameMetric(effectiveFlameMetric())
      ? Math.min(total, 1)
      : Math.min(total, 1_000);
    const span = clamp(endNs - startNs, minSpan, total);
    const s = clamp(startNs, 0, Math.max(0, total - span));
    const e = Math.min(total, s + span);
    return [s, Math.max(s + 1, e)];
  }

  function animateZoom(targetStart, targetEnd, durationMs = 140, onComplete = null) {
    cancelZoomAnim();
    const [tStart, tEnd] = clampViewport(targetStart, targetEnd);
    const s0 = state.zoomStartNs;
    const e0 = state.zoomEndNs;
    if (Math.abs(tStart - s0) < 1 && Math.abs(tEnd - e0) < 1) {
      renderFlameGraph();
      if (onComplete) onComplete();
      return;
    }
    const t0 = performance.now();
    const step = (now) => {
      const p = clamp((now - t0) / durationMs, 0, 1);
      const ease = 1 - Math.pow(1 - p, 3);
      state.zoomStartNs = s0 + (tStart - s0) * ease;
      state.zoomEndNs = e0 + (tEnd - e0) * ease;
      renderFlameGraph();
      if (p < 1) {
        state.zoomAnimRaf = requestAnimationFrame(step);
      } else {
        state.zoomAnimRaf = null;
        if (onComplete) onComplete();
      }
    };
    state.zoomAnimRaf = requestAnimationFrame(step);
  }

  function zoomToSelectedSpan(start, end) {
    const selected = state.selectedSpan;
    if (
      selected &&
      (selected.type === "sql" ||
        selected.type === "http" ||
        selected.type === "redis" ||
        selected.type === "err")
    ) {
      // Track rectangles and lanes only reflect the new viewport after its final draw.
      animateZoom(start, end, 140, () => {
        if (state.selectedSpan === selected) scrollSelectedSpanIntoView();
      });
      return;
    }
    animateZoom(start, end);
    scrollSelectedSpanIntoView();
  }

  function scheduleFlameRender() {
    if (state.flameRaf !== null) return;
    state.flameRaf = requestAnimationFrame(() => {
      state.flameRaf = null;
      renderFlameGraph();
    });
  }

  function zoomAroundFraction(frac, factor, animated = false) {
    const total = activeTotalDurNs();
    const curStart = state.zoomStartNs;
    const curEnd = state.zoomEndNs;
    const curSpan = Math.max(1, curEnd - curStart);
    const anchorNs = curStart + frac * curSpan;
    const minSpan = isMemoryFlameMetric(effectiveFlameMetric())
      ? Math.min(total, 1)
      : Math.min(total, 1_000);
    const nextSpan = clamp(curSpan * factor, minSpan, total);
    let nextStart = anchorNs - frac * nextSpan;
    let nextEnd = nextStart + nextSpan;
    if (nextStart < 0) {
      nextStart = 0;
      nextEnd = nextSpan;
    }
    if (nextEnd > total) {
      nextEnd = total;
      nextStart = Math.max(0, total - nextSpan);
    }
    if (animated) {
      animateZoom(nextStart, nextEnd, 110);
    } else {
      cancelZoomAnim();
      state.zoomStartNs = nextStart;
      state.zoomEndNs = nextEnd;
      scheduleFlameRender();
    }
  }

  function panByFraction(deltaFrac, animated = false) {
    const total = activeTotalDurNs();
    const span = Math.max(1, state.zoomEndNs - state.zoomStartNs);
    const nextStart = clamp(state.zoomStartNs + deltaFrac * span, 0, Math.max(0, total - span));
    const nextEnd = Math.min(total, nextStart + span);
    if (animated) {
      animateZoom(nextStart, nextEnd, 100);
    } else {
      cancelZoomAnim();
      state.zoomStartNs = nextStart;
      state.zoomEndNs = nextEnd;
      scheduleFlameRender();
    }
  }

  function scrollSelectedSpanIntoView() {
    if (!state.detail || !state.selectedSpan || state.activeTab !== "flame") return;
    let y = null;
    if (state.selectedSpan.type === "agg") {
      const a = activeAggLayout().byId.get(state.selectedSpan.aggId);
      if (a) y = FLAME_PAD_TOP + a.depth * FLAME_ROW_H;
    } else if (state.selectedSpan.type === "php") {
      const n = state.nodesById.get(state.selectedSpan.nodeId);
      if (n) {
        const row = (state.fiberRowOffset.get(n.fiber_id) || 0) + n.depth;
        y = FLAME_PAD_TOP + row * FLAME_ROW_H;
      }
    } else if (state.selectedSpan.type === "sql") {
      const r = state.rects.find((x) => x.queryIdx === state.selectedSpan.queryIdx);
      if (r) y = r.y;
    } else if (state.selectedSpan.type === "http") {
      const r = state.rects.find((x) => x.httpIdx === state.selectedSpan.httpIdx);
      if (r) y = r.y;
    } else if (state.selectedSpan.type === "redis") {
      const r = state.rects.find((x) => x.redisIdx === state.selectedSpan.redisIdx);
      if (r) y = r.y;
    } else if (state.selectedSpan.type === "err") {
      const r = state.rects.find((x) => x.errIdx === state.selectedSpan.errIdx);
      if (r) y = r.y;
    }
    if (y === null) return;

    const wrap = els.flameWrap;
    const viewTop = wrap.scrollTop;
    const viewH = wrap.clientHeight || 260;
    const rowH = FLAME_ROW_H;
    if (y < viewTop + FLAME_PAD_TOP || y + rowH > viewTop + viewH - 6) {
      wrap.scrollTop = Math.max(0, Math.round(y - Math.max(FLAME_PAD_TOP, (viewH - rowH) / 2)));
    }
  }

  function focusSelectedOrRange() {
    if (!state.detail) return;
    const total = activeTotalDurNs();
    if (state.rangeSelect && state.rangeSelect.endNs > state.rangeSelect.startNs) {
      const { startNs, endNs } = state.rangeSelect;
      state.rangeSelect = null;
      animateZoom(startNs, endNs);
      renderSpanInspector();
      return;
    }
    if (!state.selectedSpan) return;
    if (state.selectedSpan.type === "php") {
      const n = state.nodesById.get(state.selectedSpan.nodeId);
      if (!n) return;
      const dur = Math.max(1, n.end_ns - n.start_ns);
      const pad = dur * 0.04;
      zoomToSelectedSpan(Math.max(0, n.start_ns - pad), Math.min(total, n.end_ns + pad));
    } else if (state.selectedSpan.type === "sql") {
      const q = (state.detail.queries || [])[state.selectedSpan.queryIdx];
      if (!q) return;
      const dur = Math.max(1, q.duration_ns);
      const pad = Math.max(dur * 2, 20_000);
      zoomToSelectedSpan(Math.max(0, q.start_ns - pad), Math.min(total, q.start_ns + dur + pad));
    } else if (state.selectedSpan.type === "http") {
      const h = (state.detail.http_requests || [])[state.selectedSpan.httpIdx];
      if (!h) return;
      const dur = Math.max(1, h.duration_ns);
      const pad = Math.max(dur * 0.5, 20_000);
      zoomToSelectedSpan(Math.max(0, h.start_ns - pad), Math.min(total, h.start_ns + dur + pad));
    } else if (state.selectedSpan.type === "redis") {
      const rc = (state.detail.redis_commands || [])[state.selectedSpan.redisIdx];
      if (!rc) return;
      const dur = Math.max(1, rc.duration_ns);
      const pad = Math.max(dur * 2, 20_000);
      zoomToSelectedSpan(Math.max(0, rc.start_ns - pad), Math.min(total, rc.start_ns + dur + pad));
    } else if (state.selectedSpan.type === "err") {
      const er = (state.detail.errors || [])[state.selectedSpan.errIdx];
      if (!er) return;
      const pad = Math.max(total * 0.06, 50_000);
      zoomToSelectedSpan(Math.max(0, er.timestamp_ns - pad), Math.min(total, er.timestamp_ns + pad));
    } else if (state.selectedSpan.type === "agg") {
      const a = activeAggLayout().byId.get(state.selectedSpan.aggId);
      if (!a) return;
      const dur = Math.max(1, a.endNs - a.startNs);
      const pad = dur * 0.03;
      zoomToSelectedSpan(Math.max(0, a.startNs - pad), Math.min(total, a.endNs + pad));
    }
  }

  function resetZoom(animated = true) {
    if (!state.detail) return;
    state.rangeSelect = null;
    if (animated) {
      animateZoom(0, activeTotalDurNs());
    } else {
      cancelZoomAnim();
      state.zoomStartNs = 0;
      state.zoomEndNs = activeTotalDurNs();
      renderFlameGraph();
    }
    renderSpanInspector();
  }

  // ---- Minimap Overview ----

  function buildMinimapCache(width, height, dpr) {
    const d = state.detail;
    const effMetric = effectiveFlameMetric();
    const totalDur = activeTotalDurNs();
    const key = `${d.summary.id}:${state.viewMode}:${effMetric}:${state.colorMode}:${width}:${dpr}`;
    if (state.minimapCache && state.minimapCacheKey === key) {
      return state.minimapCache;
    }

    const off = document.createElement("canvas");
    off.width = Math.floor(width * dpr);
    off.height = Math.floor(height * dpr);
    const ctx = off.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    ctx.fillStyle = "#12151e";
    ctx.fillRect(0, 0, width, height);

    const padX = FLAME_PAD_X;
    const plotW = Math.max(1, width - padX * 2);

    if (state.viewMode === "flame") {
      const layout = activeAggLayout();
      const maxRows = Math.max(1, layout.maxDepth + 1);
      const availH = Math.max(1, height - 4);
      const rowStep = Math.min(4.5, availH / maxRows);
      const barH = Math.max(1, rowStep - 0.35);
      const isMem = isMemoryFlameMetric(effMetric);
      const rowLastX = new Map();
      // Pass 1: draw passive/container frames (or all frames in time mode);
      // Pass 2 (memory mode only): overlay active self-memory frames so deep leaves stay visible.
      const passes = isMem ? [false, true] : [null];
      for (const wantActive of passes) {
        rowLastX.clear();
        for (const a of layout.nodes) {
          if (wantActive !== null && (a.selfWeight > 0) !== wantActive) continue;
          const y = 2 + a.depth * rowStep;
          if (y >= height - 1) continue;
          const x0 = padX + (a.startNs / totalDur) * plotW;
          const x1 = padX + (a.endNs / totalDur) * plotW;
          const w = Math.max(1, x1 - x0);
          const pixRow = Math.floor(y);
          const last = rowLastX.get(pixRow) ?? -999;
          if (w < 1.5 && x0 < last && !wantActive) continue;
          rowLastX.set(pixRow, x0 + w);
          const sym = d.symbols[String(a.symbol_id)];
          ctx.fillStyle = colorForAggNode(a, layout.maxSelf, sym, effMetric);
          ctx.fillRect(x0, y, w, barH);
        }
      }
    } else {
      const queries = d.queries || [];
      const httpReqs = d.http_requests || [];
      const redisCmds = d.redis_commands || [];
      const sqlStripH = queries.length > 0 ? 6 : 0;
      const httpStripH = httpReqs.length > 0 ? 6 : 0;
      const redisStripH = redisCmds.length > 0 ? 6 : 0;
      const phpAreaH = Math.max(12, height - 4 - sqlStripH - httpStripH - redisStripH);
      const maxRows = Math.max(1, state.baseTotalRows);
      const rowStep = Math.min(4.5, phpAreaH / maxRows);
      const barH = Math.max(1, rowStep - 0.35);

      const rowLastX = new Map();
      for (const n of d.nodes) {
        const row = (state.fiberRowOffset.get(n.fiber_id) || 0) + n.depth;
        const y = 2 + row * rowStep;
        if (y >= phpAreaH + 2) continue;
        const x0 = padX + (n.start_ns / totalDur) * plotW;
        const x1 = padX + (Math.max(n.end_ns, n.start_ns + 1) / totalDur) * plotW;
        const w = Math.max(1, x1 - x0);
        const pixRow = Math.floor(y);
        const last = rowLastX.get(pixRow) ?? -999;
        if (w < 1.5 && x0 < last) continue;
        rowLastX.set(pixRow, x0 + w);
        const sym = d.symbols[String(n.symbol_id)];
        ctx.fillStyle = colorForMetrics(n.observed_self_ns, state.maxSelfNs, n.flags, n.unclosed, sym);
        ctx.fillRect(x0, y, w, barH);
      }

      if (queries.length > 0) {
        const ySql = height - sqlStripH - httpStripH - redisStripH + 1;
        for (const q of queries) {
          const x0 = padX + (q.start_ns / totalDur) * plotW;
          const x1 = padX + ((q.start_ns + Math.max(1, q.duration_ns)) / totalDur) * plotW;
          ctx.fillStyle = q.error ? "#ef4444" : "#14b8a6";
          ctx.fillRect(x0, ySql, Math.max(1.5, x1 - x0), 4);
        }
      }

      if (httpReqs.length > 0) {
        const yHttp = height - httpStripH - redisStripH + 1;
        for (const h of httpReqs) {
          const x0 = padX + (h.start_ns / totalDur) * plotW;
          const x1 = padX + ((h.start_ns + Math.max(1, h.duration_ns)) / totalDur) * plotW;
          ctx.fillStyle = h.error ? "#ef4444" : "#38bdf8";
          ctx.fillRect(x0, yHttp, Math.max(1.5, x1 - x0), 4);
        }
      }

      if (redisCmds.length > 0) {
        const yRedis = height - redisStripH + 1;
        for (const rc of redisCmds) {
          const x0 = padX + (rc.start_ns / totalDur) * plotW;
          const x1 = padX + ((rc.start_ns + Math.max(1, rc.duration_ns)) / totalDur) * plotW;
          ctx.fillStyle = rc.error ? "#ef4444" : rc.pipeline ? "#8b5cf6" : "#f43f5e";
          ctx.fillRect(x0, yRedis, Math.max(1.5, x1 - x0), 4);
        }
      }
    }

    state.minimapCache = off;
    state.minimapCacheKey = key;
    return off;
  }

  function renderMinimap() {
    const d = state.detail;
    if (!d) return;
    const mm = els.minimap;
    const width = Math.max(400, mm.parentElement.clientWidth - 2);
    const height = MINIMAP_H;
    const dpr = window.devicePixelRatio || 1;

    if (mm.width !== Math.floor(width * dpr) || mm.height !== Math.floor(height * dpr)) {
      mm.width = Math.floor(width * dpr);
      mm.height = Math.floor(height * dpr);
      mm.style.width = `${width}px`;
      mm.style.height = `${height}px`;
    }

    const cache = buildMinimapCache(width, height, dpr);
    const ctx = mm.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.drawImage(cache, 0, 0, width, height);

    const padX = FLAME_PAD_X;
    const plotW = Math.max(1, width - padX * 2);
    const totalDur = activeTotalDurNs();
    const rawX0 = padX + clamp(state.zoomStartNs / totalDur, 0, 1) * plotW;
    const rawX1 = padX + clamp(state.zoomEndNs / totalDur, 0, 1) * plotW;
    const bw = Math.min(plotW, Math.max(10, rawX1 - rawX0));
    const rightEdge = Math.min(padX + plotW, rawX0 + bw);
    const bx0 = rightEdge - bw;

    ctx.fillStyle = "rgba(9, 11, 16, 0.62)";
    if (bx0 > 0) ctx.fillRect(0, 0, bx0, height);
    if (rightEdge < width) ctx.fillRect(rightEdge, 0, width - rightEdge, height);

    ctx.fillStyle = "rgba(59, 130, 246, 0.14)";
    ctx.fillRect(bx0, 1, bw, height - 2);
    ctx.strokeStyle = "#60a5fa";
    ctx.lineWidth = 1.5;
    ctx.strokeRect(bx0 + 0.5, 1, bw - 1, height - 2);

    ctx.fillStyle = "#93c5fd";
    ctx.fillRect(bx0 - 1.5, 9, 3, height - 18);
    ctx.fillRect(rightEdge - 1.5, 9, 3, height - 18);
  }

  // ---- Main Flame Graph Canvas (Scene Cache + Fast Overlay) ----

  function renderFlameOverlay() {
    const canvas = els.canvas;
    if (!state.sceneCache || !state.detail) return;
    const dpr = window.devicePixelRatio || 1;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, state.sceneW, state.sceneH);
    ctx.drawImage(state.sceneCache, 0, 0, state.sceneW, state.sceneH);

    const viewStart = state.zoomStartNs;
    const viewEnd = Math.max(viewStart + 1, state.zoomEndNs);
    const viewSpan = viewEnd - viewStart;
    const plotW = Math.max(1, state.sceneW - FLAME_PAD_X * 2);

    if (state.rangeSelect && state.rangeSelect.endNs > state.rangeSelect.startNs) {
      const rx0 = FLAME_PAD_X + clamp((state.rangeSelect.startNs - viewStart) / viewSpan, 0, 1) * plotW;
      const rx1 = FLAME_PAD_X + clamp((state.rangeSelect.endNs - viewStart) / viewSpan, 0, 1) * plotW;
      const rw = Math.max(2, rx1 - rx0);
      ctx.fillStyle = "rgba(56, 189, 248, 0.18)";
      ctx.fillRect(rx0, 20, rw, state.sceneH - 20);
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(rx0 + 0.5, 20);
      ctx.lineTo(rx0 + 0.5, state.sceneH);
      ctx.moveTo(rx0 + rw - 0.5, 20);
      ctx.lineTo(rx0 + rw - 0.5, state.sceneH);
      ctx.stroke();

      const deltaText = `Δ ${fmtDur(state.rangeSelect.endNs - state.rangeSelect.startNs)}`;
      ctx.font = "11px ui-monospace, monospace";
      const tw = ctx.measureText(deltaText).width + 12;
      const lx = clamp(rx0 + rw / 2 - tw / 2, 4, state.sceneW - tw - 4);
      ctx.fillStyle = "#0369a1";
      ctx.fillRect(lx, 2, tw, 17);
      ctx.fillStyle = "#f0f9ff";
      ctx.fillText(deltaText, lx + 6, 14);
    }

    if (state.hoveredRect) {
      const r = state.hoveredRect;
      ctx.fillStyle = "rgba(255, 255, 255, 0.14)";
      ctx.fillRect(r.x, r.y, r.w, r.h);
      ctx.strokeStyle = "#f8fafc";
      ctx.lineWidth = 1.3;
      ctx.strokeRect(r.x + 0.5, r.y + 0.5, Math.max(0, r.w - 1), r.h - 1);
    }

    if (state.hoverX !== null && state.hoverX >= FLAME_PAD_X && state.hoverX <= FLAME_PAD_X + plotW) {
      const x = Math.round(state.hoverX) + 0.5;
      ctx.save();
      ctx.strokeStyle = "rgba(148, 163, 184, 0.48)";
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(x, 20);
      ctx.lineTo(x, state.sceneH);
      ctx.stroke();
      ctx.restore();

      const frac = clamp((state.hoverX - FLAME_PAD_X) / plotW, 0, 1);
      const tsNs = viewStart + frac * viewSpan;
      const effMetric = effectiveFlameMetric();
      const label =
        state.viewMode === "flame"
          ? isMemoryFlameMetric(effMetric)
            ? `${((tsNs * 100) / activeTotalDurNs()).toFixed(1)}% · ${fmtBytes(tsNs)}`
            : `${((tsNs * 100) / activeTotalDurNs()).toFixed(1)}% · ${fmtMs(tsNs)} ms`
          : `${fmtMs(tsNs)} ms`;
      ctx.font = "11px ui-monospace, monospace";
      const pillW = ctx.measureText(label).width + 12;
      const pillX = clamp(state.hoverX - pillW / 2, 2, state.sceneW - pillW - 2);
      ctx.fillStyle = "#1e293b";
      ctx.fillRect(pillX, 2, pillW, 17);
      ctx.strokeStyle = "#475569";
      ctx.lineWidth = 1;
      ctx.strokeRect(pillX + 0.5, 2.5, pillW - 1, 16);
      ctx.fillStyle = "#e2e8f0";
      ctx.fillText(label, pillX + 6, 14);
    }
  }

  function renderFlameGraph() {
    const d = state.detail;
    if (!d) return;

    renderMinimap();

    const canvas = els.canvas;
    const parentWidth = Math.max(400, els.flameWrap.clientWidth - 2);
    const dpr = window.devicePixelRatio || 1;
    const rowH = FLAME_ROW_H;
    const padTop = FLAME_PAD_TOP;
    const padX = FLAME_PAD_X;

    const viewStart = state.zoomStartNs;
    const viewEnd = Math.max(viewStart + 1, state.zoomEndNs);
    const viewSpan = viewEnd - viewStart;
    const plotW = Math.max(1, parentWidth - padX * 2);

    let totalRows = 1;
    const queries = d.queries || [];
    const httpReqs = d.http_requests || [];
    const redisCmds = d.redis_commands || [];
    const errEvents = d.errors || [];
    const sqlPlaced = [];
    const httpPlaced = [];
    const redisPlaced = [];
    const errPlaced = [];
    const sqlRow = state.baseTotalRows;
    let httpRow = state.baseTotalRows;
    let redisRow = state.baseTotalRows;
    let errRow = state.baseTotalRows;

    const effMetric = effectiveFlameMetric();
    const aggLayout = activeAggLayout();

    if (state.viewMode === "flame") {
      totalRows = Math.max(2, aggLayout.maxDepth + 2);
    } else {
      totalRows = state.baseTotalRows;
      if (queries.length > 0) {
        const laneEnds = [];
        const maxSqlLanes = 6;
        for (let idx = 0; idx < queries.length; idx++) {
          const q = queries[idx];
          const qEnd = Math.max(q.start_ns + q.duration_ns, q.start_ns + 1);
          if (qEnd < viewStart || q.start_ns > viewEnd) continue;

          const x0 = padX + Math.max(0, (q.start_ns - viewStart) / viewSpan) * plotW;
          const x1 = padX + Math.min(1, (qEnd - viewStart) / viewSpan) * plotW;
          const w = Math.max(2.5, x1 - x0);

          let lane = -1;
          for (let l = 0; l < laneEnds.length; l++) {
            if (laneEnds[l] <= x0 - 1) {
              lane = l;
              break;
            }
          }
          if (lane === -1) {
            if (laneEnds.length < maxSqlLanes) {
              lane = laneEnds.length;
              laneEnds.push(0);
            } else {
              lane = 0;
              for (let l = 1; l < laneEnds.length; l++) {
                if (laneEnds[l] < laneEnds[lane]) lane = l;
              }
            }
          }
          laneEnds[lane] = x0 + w;
          sqlPlaced.push({ idx, q, x0, w, lane });
        }
        totalRows += 1 + Math.max(1, laneEnds.length);
      }
      httpRow = totalRows;
      if (httpReqs.length > 0) {
        const laneEnds = [];
        const maxHttpLanes = 12;
        for (let idx = 0; idx < httpReqs.length; idx++) {
          const hr = httpReqs[idx];
          const hEnd = Math.max(hr.start_ns + hr.duration_ns, hr.start_ns + 1);
          if (hEnd < viewStart || hr.start_ns > viewEnd) continue;

          const x0 = padX + Math.max(0, (hr.start_ns - viewStart) / viewSpan) * plotW;
          const x1 = padX + Math.min(1, (hEnd - viewStart) / viewSpan) * plotW;
          const w = Math.max(3.0, x1 - x0);

          let lane = -1;
          for (let l = 0; l < laneEnds.length; l++) {
            if (laneEnds[l] <= x0 - 1) {
              lane = l;
              break;
            }
          }
          if (lane === -1) {
            if (laneEnds.length < maxHttpLanes) {
              lane = laneEnds.length;
              laneEnds.push(0);
            } else {
              lane = 0;
              for (let l = 1; l < laneEnds.length; l++) {
                if (laneEnds[l] < laneEnds[lane]) lane = l;
              }
            }
          }
          laneEnds[lane] = x0 + w;
          httpPlaced.push({ idx, hr, x0, w, lane });
        }
        totalRows += 1 + Math.max(1, laneEnds.length);
      }
      redisRow = totalRows;
      if (redisCmds.length > 0) {
        const laneEnds = [];
        const maxRedisLanes = 6;
        for (let idx = 0; idx < redisCmds.length; idx++) {
          const rc = redisCmds[idx];
          const rEnd = Math.max(rc.start_ns + rc.duration_ns, rc.start_ns + 1);
          if (rEnd < viewStart || rc.start_ns > viewEnd) continue;

          const x0 = padX + Math.max(0, (rc.start_ns - viewStart) / viewSpan) * plotW;
          const x1 = padX + Math.min(1, (rEnd - viewStart) / viewSpan) * plotW;
          const w = Math.max(2.5, x1 - x0);

          let lane = -1;
          for (let l = 0; l < laneEnds.length; l++) {
            if (laneEnds[l] <= x0 - 1) {
              lane = l;
              break;
            }
          }
          if (lane === -1) {
            if (laneEnds.length < maxRedisLanes) {
              lane = laneEnds.length;
              laneEnds.push(0);
            } else {
              lane = 0;
              for (let l = 1; l < laneEnds.length; l++) {
                if (laneEnds[l] < laneEnds[lane]) lane = l;
              }
            }
          }
          laneEnds[lane] = x0 + w;
          redisPlaced.push({ idx, rc, x0, w, lane });
        }
        totalRows += 1 + Math.max(1, laneEnds.length);
      }
      errRow = totalRows;
      if (errEvents.length > 0) {
        const laneEnds = [];
        const maxErrLanes = 4;
        for (let idx = 0; idx < errEvents.length; idx++) {
          const er = errEvents[idx];
          if (er.timestamp_ns < viewStart || er.timestamp_ns > viewEnd) continue;
          const x0 = padX + clamp((er.timestamp_ns - viewStart) / viewSpan, 0, 1) * plotW;
          const w = 10;
          let lane = -1;
          for (let l = 0; l < laneEnds.length; l++) {
            if (laneEnds[l] <= x0 - 2) {
              lane = l;
              break;
            }
          }
          if (lane === -1) {
            if (laneEnds.length < maxErrLanes) {
              lane = laneEnds.length;
              laneEnds.push(0);
            } else {
              lane = 0;
              for (let l = 1; l < laneEnds.length; l++) {
                if (laneEnds[l] < laneEnds[lane]) lane = l;
              }
            }
          }
          laneEnds[lane] = x0 + w;
          errPlaced.push({ idx, er, x0, w, lane });
        }
        totalRows += 1 + Math.max(1, laneEnds.length);
      }
    }

    const cssHeight = Math.max(260, padTop + totalRows * rowH + 20);
    if (canvas.width !== Math.floor(parentWidth * dpr) || canvas.height !== Math.floor(cssHeight * dpr)) {
      canvas.width = Math.floor(parentWidth * dpr);
      canvas.height = Math.floor(cssHeight * dpr);
      canvas.style.width = `${parentWidth}px`;
      canvas.style.height = `${cssHeight}px`;
    }

    if (!state.sceneCache) {
      state.sceneCache = document.createElement("canvas");
    }
    state.sceneCache.width = Math.floor(parentWidth * dpr);
    state.sceneCache.height = Math.floor(cssHeight * dpr);
    state.sceneW = parentWidth;
    state.sceneH = cssHeight;

    const ctx = state.sceneCache.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, parentWidth, cssHeight);

    if (state.viewMode === "flame") {
      if (effMetric === "mem_growth") {
        els.zoomInfo.textContent =
          aggLayout.totalWeight > 0
            ? `Memory Growth · +${fmtBytes(viewSpan)} (${((viewSpan * 100) / activeTotalDurNs()).toFixed(1)}%)`
            : "Memory Growth · 0 B";
      } else if (effMetric === "mem_released") {
        els.zoomInfo.textContent =
          aggLayout.totalWeight > 0
            ? `Memory Released · -${fmtBytes(viewSpan)} (${((viewSpan * 100) / activeTotalDurNs()).toFixed(1)}%)`
            : "Memory Released · 0 B";
      } else {
        els.zoomInfo.textContent = `Left-Heavy · ${fmtDur(viewSpan)} (${((viewSpan * 100) / activeTotalDurNs()).toFixed(1)}%)`;
      }
    } else {
      els.zoomInfo.textContent = `${fmtMs(viewStart)} - ${fmtMs(viewEnd)} ms (${fmtDur(viewSpan)})`;
    }

    // Time grid & ruler ticks
    ctx.fillStyle = "#8b95ab";
    ctx.font = "11.5px ui-monospace, monospace";
    const ticks = Math.max(4, Math.min(10, Math.floor(plotW / 150)));
    for (let i = 0; i <= ticks; i++) {
      const frac = i / ticks;
      const x = padX + frac * plotW;
      const ts = viewStart + frac * viewSpan;
      ctx.strokeStyle = "rgba(139, 149, 171, 0.14)";
      ctx.beginPath();
      ctx.moveTo(x, 20);
      ctx.lineTo(x, cssHeight);
      ctx.stroke();
      const tickLabel =
        state.viewMode === "flame"
          ? `${((ts * 100) / activeTotalDurNs()).toFixed(0)}%`
          : `${fmtMs(ts)}ms`;
      ctx.fillText(tickLabel, Math.min(parentWidth - 68, x + 3), 15);
    }

    state.rects = [];
    const hasSearch = state.searchQuery.trim().length > 0;
    const h = rowH - 3;

    if (state.viewMode === "flame") {
      if (aggLayout.nodes.length === 0) {
        ctx.fillStyle = "#8b95ab";
        ctx.font = "13px Nunito, system-ui, sans-serif";
        ctx.textAlign = "center";
        const emptyMsg =
          effMetric === "mem_growth"
            ? "No positive self memory growth recorded in this trace."
            : effMetric === "mem_released"
              ? "No memory release (negative self memory) recorded in this trace."
              : "No function spans recorded in this trace.";
        ctx.fillText(emptyMsg, parentWidth / 2, Math.max(90, cssHeight / 2));
        ctx.textAlign = "left";
        renderFlameOverlay();
        return;
      }

      const selectedAggId =
        state.selectedSpan && state.selectedSpan.type === "agg" ? state.selectedSpan.aggId : null;
      const totalAgg = activeTotalDurNs();

      ctx.font = "12px ui-monospace, monospace";
      const rowLastSubPx = new Map();

      for (const agg of aggLayout.nodes) {
        if (agg.endNs < viewStart || agg.startNs > viewEnd) continue;
        const x0 = padX + Math.max(0, (agg.startNs - viewStart) / viewSpan) * plotW;
        const x1 = padX + Math.min(1, (agg.endNs - viewStart) / viewSpan) * plotW;
        const rawW = x1 - x0;
        const w = Math.max(1.5, rawW);
        const y = padTop + agg.depth * rowH;

        const isSelected = selectedAggId === agg.id;
        const isMatch = hasSearch && state.searchMatchAgg.has(agg.id);

        if (rawW < 0.65 && !isSelected && !isMatch) {
          const lastX = rowLastSubPx.get(agg.depth) ?? -999;
          if (x0 < lastX + 1.0) continue;
          rowLastSubPx.set(agg.depth, x0);
        }

        const sym = d.symbols[String(agg.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
        const dim = (hasSearch && !isMatch) || (!hasSearch && state.selectedSpan && !isSelected);

        ctx.globalAlpha = dim ? 0.34 : 1.0;
        ctx.fillStyle = isMatch
          ? "#d97706"
          : colorForAggNode(agg, aggLayout.maxSelf, sym, effMetric);
        ctx.fillRect(x0, y, w, h);

        if (w >= 2.5 || isSelected || isMatch) {
          ctx.strokeStyle = isSelected
            ? "#f8fafc"
            : isMatch
              ? "#fde047"
              : agg.unclosed
                ? "#f59e0b"
                : "rgba(15, 17, 23, 0.72)";
          ctx.lineWidth = isSelected ? 2 : 1;
          ctx.strokeRect(x0 + 0.5, y + 0.5, Math.max(0, w - 1), h - 1);
        }

        if (w >= 36) {
          ctx.save();
          ctx.beginPath();
          ctx.rect(x0 + 4, y, w - 8, h);
          ctx.clip();
          ctx.fillStyle = "#f8fafc";
          const pct = ((agg.weight * 100) / totalAgg).toFixed(1);
          const metricVal =
            effMetric === "mem_growth"
              ? fmtGrowthBytes(agg.weight)
              : effMetric === "mem_released"
                ? fmtReleasedBytes(agg.weight)
                : fmtDur(agg.totalWallNs);
          const suffix = `(${metricVal} · ${pct}%${agg.callCount > 1 ? ` · x${agg.callCount}` : ""})`;
          const label = formatSpanLabel(ctx, sym.name, suffix, w - 10);
          ctx.fillText(label, x0 + 5, y + 16);
          ctx.restore();
        }

        state.rects.push({ x: x0, y, w, h, agg, sym });
      }
      ctx.globalAlpha = 1.0;
      renderFlameOverlay();
      return;
    }

    // ---- Chronological Timeline Mode ----

    if (d.analysis.unobserved_tail_ns > 0 && d.analysis.last_observed_ns < viewEnd) {
      const x0 = padX + Math.max(0, (d.analysis.last_observed_ns - viewStart) / viewSpan) * plotW;
      ctx.fillStyle = "rgba(245, 158, 11, 0.08)";
      ctx.fillRect(x0, padTop, padX + plotW - x0, cssHeight - padTop);
    }

    for (const fid of state.fiberIds) {
      if (state.fiberIds.length > 1) {
        const yHdr = padTop + state.fiberRowOffset.get(fid) * rowH - 4;
        ctx.fillStyle = "#8b95ab";
        ctx.font = "11px ui-monospace, monospace";
        ctx.fillText(fid === 0 ? "Main Fiber" : `Fiber #${fid}`, padX, yHdr);
      }
    }

    const selectedPhpId =
      state.selectedSpan && state.selectedSpan.type === "php" ? state.selectedSpan.nodeId : null;
    const selectedSqlIdx =
      state.selectedSpan && state.selectedSpan.type === "sql" ? state.selectedSpan.queryIdx : null;
    const selectedHttpIdx =
      state.selectedSpan && state.selectedSpan.type === "http" ? state.selectedSpan.httpIdx : null;

    ctx.font = "12px ui-monospace, monospace";
    const rowLastSubPx = new Map();

    for (const n of d.nodes) {
      const nEnd = Math.max(n.end_ns, n.start_ns + 1);
      if (nEnd < viewStart || n.start_ns > viewEnd) continue;

      const x0 = padX + Math.max(0, (n.start_ns - viewStart) / viewSpan) * plotW;
      const x1 = padX + Math.min(1, (nEnd - viewStart) / viewSpan) * plotW;
      const rawW = x1 - x0;
      const w = Math.max(1.5, rawW);
      const rowKey = (state.fiberRowOffset.get(n.fiber_id) || 0) + n.depth;
      const y = padTop + rowKey * rowH;

      const isSelected = selectedPhpId === n.id;
      const isMatch = hasSearch && state.searchMatchNodes.has(n.id);

      if (rawW < 0.65 && !isSelected && !isMatch) {
        const lastX = rowLastSubPx.get(rowKey) ?? -999;
        if (x0 < lastX + 1.0) continue;
        rowLastSubPx.set(rowKey, x0);
      }

      const sym = d.symbols[String(n.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
      const dim = (hasSearch && !isMatch) || (!hasSearch && state.selectedSpan && !isSelected);

      ctx.globalAlpha = dim ? 0.34 : 1.0;
      ctx.fillStyle = isMatch
        ? "#d97706"
        : colorForMetrics(n.observed_self_ns, state.maxSelfNs, n.flags, n.unclosed, sym);
      ctx.fillRect(x0, y, w, h);

      if (w >= 2.5 || isSelected || isMatch) {
        ctx.strokeStyle = isSelected
          ? "#f8fafc"
          : isMatch
            ? "#fde047"
            : "rgba(15, 17, 23, 0.72)";
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.strokeRect(x0 + 0.5, y + 0.5, Math.max(0, w - 1), h - 1);
      }

      if (w >= 36) {
        ctx.save();
        ctx.beginPath();
        ctx.rect(x0 + 4, y, w - 8, h);
        ctx.clip();
        ctx.fillStyle = "#f8fafc";
        const label = formatSpanLabel(ctx, sym.name, `(${fmtDur(n.wall_ns)})`, w - 10);
        ctx.fillText(label, x0 + 5, y + 16);
        ctx.restore();
      }

      state.rects.push({ x: x0, y, w, h, node: n, sym });
    }
    ctx.globalAlpha = 1.0;

    if (queries.length > 0) {
      const ySqlHdr = padTop + sqlRow * rowH + 10;
      ctx.fillStyle = "#5eead4";
      ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(`SQL Queries (${queries.length})`, padX, ySqlHdr);

      ctx.font = "12px ui-monospace, monospace";
      for (const item of sqlPlaced) {
        const { idx, q, x0, w, lane } = item;
        const ySql = padTop + (sqlRow + 1 + lane) * rowH;
        const isSelected = selectedSqlIdx === idx;
        const isMatch = hasSearch && state.searchMatchQueries.has(idx);
        const dim = (hasSearch && !isMatch) || (!hasSearch && state.selectedSpan && !isSelected);

        ctx.globalAlpha = dim ? 0.34 : 1.0;
        const isMysqli = (q.driver || "pdo") === "mysqli";
        ctx.fillStyle = q.error
          ? "#991b1b"
          : isMatch
            ? "#d97706"
            : isMysqli
              ? "#0e7490"
              : "#0f766e";
        ctx.fillRect(x0, ySql, w, h);
        ctx.strokeStyle = isSelected
          ? "#f8fafc"
          : isMatch
            ? "#fde047"
            : "rgba(15, 17, 23, 0.72)";
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.strokeRect(x0 + 0.5, ySql + 0.5, Math.max(0, w - 1), h - 1);

        if (w >= 48) {
          ctx.save();
          ctx.beginPath();
          ctx.rect(x0 + 4, ySql, w - 8, h);
          ctx.clip();
          ctx.fillStyle = "#f0fdfa";
          ctx.fillText(`${sqlDriverLabel(q.driver)}: ${q.sql}`, x0 + 5, ySql + 16);
          ctx.restore();
        }

        state.rects.push({ x: x0, y: ySql, w, h, query: q, queryIdx: idx });
      }
      ctx.globalAlpha = 1.0;
    }

    if (httpReqs.length > 0) {
      const yHttpHdr = padTop + httpRow * rowH + 10;
      const asyncCount = d.analysis ? d.analysis.async_http_requests || 0 : 0;
      const maxConc = d.analysis ? d.analysis.http_max_concurrency || 0 : 0;
      const httpHdrMeta =
        asyncCount > 0 || maxConc > 1
          ? ` (${httpReqs.length} · ${asyncCount} async · peak ×${Math.max(1, maxConc)} in-flight)`
          : ` (${httpReqs.length})`;
      ctx.fillStyle = "#38bdf8";
      ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(`HTTP Outbound${httpHdrMeta}`, padX, yHttpHdr);

      ctx.font = "12px ui-monospace, monospace";
      for (const item of httpPlaced) {
        const { idx, hr, x0, w, lane } = item;
        const yHttp = padTop + (httpRow + 1 + lane) * rowH;
        const isSelected = selectedHttpIdx === idx;
        const isMatch = hasSearch && state.searchMatchHttp.has(idx);
        const dim = (hasSearch && !isMatch) || (!hasSearch && state.selectedSpan && !isSelected);

        ctx.globalAlpha = dim ? 0.34 : 1.0;
        ctx.fillStyle = hr.error
          ? "#991b1b"
          : isMatch
            ? "#d97706"
            : hr.async
              ? "#4f46e5"
              : "#0369a1";
        ctx.fillRect(x0, yHttp, w, h);
        ctx.strokeStyle = isSelected
          ? "#f8fafc"
          : isMatch
            ? "#fde047"
            : "rgba(15, 17, 23, 0.72)";
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.strokeRect(x0 + 0.5, yHttp + 0.5, Math.max(0, w - 1), h - 1);

        if (w >= 48) {
          ctx.save();
          ctx.beginPath();
          ctx.rect(x0 + 4, yHttp, w - 8, h);
          ctx.clip();
          ctx.fillStyle = "#f0f9ff";
          const codeTxt = hr.status_code > 0 ? String(hr.status_code) : `ERR#${hr.curl_errno}`;
          const asyncPrefix = hr.async ? "[async] " : "";
          ctx.fillText(
            `${asyncPrefix}${hr.method} ${hr.host}${hr.path} (${codeTxt} · ${fmtDur(hr.duration_ns)})`,
            x0 + 5,
            yHttp + 16
          );
          ctx.restore();
        }

        state.rects.push({ x: x0, y: yHttp, w, h, http: hr, httpIdx: idx });
      }
      ctx.globalAlpha = 1.0;
    }

    if (redisCmds.length > 0) {
      const selectedRedisIdx =
        state.selectedSpan && state.selectedSpan.type === "redis" ? state.selectedSpan.redisIdx : -1;
      const yRedisHdr = padTop + redisRow * rowH + 10;
      const hitRate =
        d.analysis && d.analysis.redis_hit_rate_pct !== null && d.analysis.redis_hit_rate_pct !== undefined
          ? ` · hit rate ${Number(d.analysis.redis_hit_rate_pct).toFixed(0)}%`
          : "";
      ctx.fillStyle = "#fda4af";
      ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(`Redis (${redisCmds.length}${hitRate})`, padX, yRedisHdr);

      ctx.font = "12px ui-monospace, monospace";
      for (const item of redisPlaced) {
        const { idx, rc, x0, w, lane } = item;
        const yRedis = padTop + (redisRow + 1 + lane) * rowH;
        const isSelected = selectedRedisIdx === idx;
        const isMatch = hasSearch && state.searchMatchRedis.has(idx);
        const dim = (hasSearch && !isMatch) || (!hasSearch && state.selectedSpan && !isSelected);

        ctx.globalAlpha = dim ? 0.34 : 1.0;
        ctx.fillStyle = rc.error
          ? "#991b1b"
          : isMatch
            ? "#d97706"
            : rc.pipeline
              ? "#6d28d9"
              : rc.miss
                ? "#b45309"
                : "#be123c";
        ctx.fillRect(x0, yRedis, w, h);
        ctx.strokeStyle = isSelected
          ? "#f8fafc"
          : isMatch
            ? "#fde047"
            : "rgba(15, 17, 23, 0.72)";
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.strokeRect(x0 + 0.5, yRedis + 0.5, Math.max(0, w - 1), h - 1);

        if (w >= 48) {
          ctx.save();
          ctx.beginPath();
          ctx.rect(x0 + 4, yRedis, w - 8, h);
          ctx.clip();
          ctx.fillStyle = "#fff1f2";
          const keyPart = rc.key_pattern ? ` ${rc.key_pattern}` : "";
          const batchPart = rc.pipeline && rc.batch_size > 0 ? ` [${rc.batch_size}]` : "";
          ctx.fillText(`${rc.command}${batchPart}${keyPart} (${fmtDur(rc.duration_ns)})`, x0 + 5, yRedis + 16);
          ctx.restore();
        }

        state.rects.push({ x: x0, y: yRedis, w, h, redis: rc, redisIdx: idx });
      }
      ctx.globalAlpha = 1.0;
    }

    if (errEvents.length > 0) {
      const selectedErrIdx =
        state.selectedSpan && state.selectedSpan.type === "err" ? state.selectedSpan.errIdx : -1;
      const yErrHdr = padTop + errRow * rowH + 10;
      ctx.fillStyle = "#f87171";
      ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(`Errors & Exceptions (${errEvents.length})`, padX, yErrHdr);

      ctx.font = "11.5px ui-monospace, monospace";
      for (const item of errPlaced) {
        const { idx, er, x0, w, lane } = item;
        const yErr = padTop + (errRow + 1 + lane) * rowH;
        const isSelected = selectedErrIdx === idx;
        const dim = !hasSearch && state.selectedSpan && !isSelected;

        ctx.globalAlpha = dim ? 0.36 : er.suppressed ? 0.65 : 1.0;
        ctx.fillStyle =
          er.uncaught || er.severity === "fatal"
            ? "#dc2626"
            : er.severity === "error" || er.severity === "warning"
              ? "#ea580c"
              : er.severity === "deprecation"
                ? "#9333ea"
                : "#64748b";
        ctx.fillRect(x0, yErr, w, h);
        ctx.strokeStyle = isSelected ? "#f8fafc" : "rgba(15, 17, 23, 0.85)";
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.strokeRect(x0 + 0.5, yErr + 0.5, w - 1, h - 1);

        state.rects.push({ x: x0, y: yErr, w, h, err: er, errIdx: idx });
      }
      ctx.globalAlpha = 1.0;
    }

    renderFlameOverlay();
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

  // ---- Breadcrumbs & Bottom Span Inspector ----

  function buildPhpBreadcrumbHtml(nodeId) {
    const d = state.detail;
    const chain = [];
    let cur = nodeId;
    while (cur !== undefined && cur !== null) {
      const n = state.nodesById.get(cur);
      if (!n) break;
      chain.push(n);
      cur = state.parentById.get(cur);
    }
    chain.reverse();
    if (chain.length <= 1) return "";
    const parts = chain.map((n, idx) => {
      const sym = d.symbols[String(n.symbol_id)];
      const label = shortSymbolName(sym ? sym.name : "<unknown>");
      if (idx === chain.length - 1) {
        return `<span class="crumb-current">${esc(label)}</span>`;
      }
      return `<button class="crumb-btn" data-crumb-node="${n.id}" title="${esc(sym ? sym.name : "")}">${esc(label)}</button>`;
    });
    return `<div class="inspector-breadcrumbs">${parts.join('<span class="crumb-sep">&rsaquo;</span>')}</div>`;
  }

  function buildAggBreadcrumbHtml(aggId) {
    const d = state.detail;
    const byId = activeAggLayout().byId;
    const chain = [];
    let cur = aggId;
    while (cur !== undefined && cur !== null) {
      const a = byId.get(cur);
      if (!a) break;
      chain.push(a);
      cur = a.parentId;
    }
    chain.reverse();
    if (chain.length <= 1) return "";
    const parts = chain.map((a, idx) => {
      const sym = d.symbols[String(a.symbol_id)];
      const label = shortSymbolName(sym ? sym.name : "<unknown>");
      if (idx === chain.length - 1) {
        return `<span class="crumb-current">${esc(label)}</span>`;
      }
      return `<button class="crumb-btn" data-crumb-agg="${a.id}" title="${esc(sym ? sym.name : "")}">${esc(label)}</button>`;
    });
    return `<div class="inspector-breadcrumbs">${parts.join('<span class="crumb-sep">&rsaquo;</span>')}</div>`;
  }

  function findEnclosingPhpNodeForSql(q) {
    const d = state.detail;
    let best = null;
    for (const n of d.nodes) {
      if (n.start_ns <= q.start_ns && n.end_ns >= q.start_ns) {
        if (!best || n.depth > best.depth) {
          best = n;
        }
      }
    }
    return best;
  }

  function renderSpanInspector() {
    const el = els.spanInspector;
    const d = state.detail;
    if (!d) {
      el.classList.add("hidden");
      return;
    }

    if (state.rangeSelect && state.rangeSelect.endNs > state.rangeSelect.startNs) {
      const { startNs, endNs } = state.rangeSelect;
      let callsIn = 0;
      for (const n of d.nodes) {
        if (n.end_ns >= startNs && n.start_ns <= endNs) callsIn++;
      }
      let sqlIn = 0;
      let sqlFullNs = 0;
      const sqlOverlapIntervals = [];
      for (const q of d.queries || []) {
        const qe = q.start_ns + Math.max(1, q.duration_ns);
        if (qe >= startNs && q.start_ns <= endNs) {
          sqlIn++;
          sqlFullNs += q.duration_ns;
          const ovStart = Math.max(q.start_ns, startNs);
          const ovEnd = Math.min(qe, endNs);
          if (ovEnd > ovStart) {
            sqlOverlapIntervals.push([ovStart, ovEnd]);
          }
        }
      }
      const sqlOverlapNs = mergeIntervalsTotalNs(sqlOverlapIntervals);
      const sqlTimeDesc =
        sqlIn === 0
          ? "0"
          : sqlOverlapNs === sqlFullNs
            ? `${sqlIn} (${fmtDur(sqlOverlapNs)})`
            : `${sqlIn} (${fmtDur(sqlOverlapNs)} in range · ${fmtDur(sqlFullNs)} full query duration)`;

      let httpIn = 0;
      let httpFullNs = 0;
      const httpOverlapIntervals = [];
      for (const hr of d.http_requests || []) {
        const he = hr.start_ns + Math.max(1, hr.duration_ns);
        if (he >= startNs && hr.start_ns <= endNs) {
          httpIn++;
          httpFullNs += hr.duration_ns;
          const ovStart = Math.max(hr.start_ns, startNs);
          const ovEnd = Math.min(he, endNs);
          if (ovEnd > ovStart) {
            httpOverlapIntervals.push([ovStart, ovEnd]);
          }
        }
      }
      const httpOverlapNs = mergeIntervalsTotalNs(httpOverlapIntervals);
      const httpTimeDesc =
        httpIn === 0
          ? "0"
          : httpOverlapNs === httpFullNs
            ? `${httpIn} (${fmtDur(httpOverlapNs)})`
            : `${httpIn} (${fmtDur(httpOverlapNs)} in range · ${fmtDur(httpFullNs)} full HTTP duration)`;

      let redisIn = 0;
      let redisFullNs = 0;
      const redisOverlapIntervals = [];
      for (const rc of d.redis_commands || []) {
        const re = rc.start_ns + Math.max(1, rc.duration_ns);
        if (re >= startNs && rc.start_ns <= endNs) {
          redisIn++;
          redisFullNs += rc.duration_ns;
          const ovStart = Math.max(rc.start_ns, startNs);
          const ovEnd = Math.min(re, endNs);
          if (ovEnd > ovStart) {
            redisOverlapIntervals.push([ovStart, ovEnd]);
          }
        }
      }
      const redisOverlapNs = mergeIntervalsTotalNs(redisOverlapIntervals);
      const redisTimeDesc =
        redisIn === 0
          ? "0"
          : redisOverlapNs === redisFullNs
            ? `${redisIn} (${fmtDur(redisOverlapNs)})`
            : `${redisIn} (${fmtDur(redisOverlapNs)} in range · ${fmtDur(redisFullNs)} full Redis duration)`;

      el.className = "span-inspector is-range";
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <span class="badge badge-accent">Range Selection</span>
            <span>${fmtMs(startNs)} ms &rarr; ${fmtMs(endNs)} ms (Δ ${fmtDur(endNs - startNs)})</span>
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm btn-primary" data-insp-act="zoom-range">Zoom to Range (F)</button>
            <button class="btn btn-sm" data-insp-act="close">Clear</button>
          </div>
        </div>
        <div class="inspector-meta">
          <span>Overlapping PHP spans: <strong>${callsIn}</strong></span>
          <span>SQL queries in range: <strong>${sqlTimeDesc}</strong></span>
          <span>HTTP requests in range: <strong>${httpTimeDesc}</strong></span>
          <span>Redis commands in range: <strong>${redisTimeDesc}</strong></span>
        </div>`;
      return;
    }

    if (!state.selectedSpan) {
      el.classList.add("hidden");
      return;
    }

    if (state.selectedSpan.type === "agg") {
      const layout = activeAggLayout();
      const a = layout.byId.get(state.selectedSpan.aggId);
      if (!a) {
        el.classList.add("hidden");
        return;
      }
      const sym = d.symbols[String(a.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
      const loc = sym.filename ? `${sym.filename}:${sym.line}` : "(internal)";
      const effMetric = effectiveFlameMetric();
      const pct = ((a.weight * 100) / activeTotalDurNs()).toFixed(1);
      const avgNs = a.totalWallNs / Math.max(1, a.callCount);
      const hasMem = Boolean(d.analysis && d.analysis.has_memory);
      const avgMemStr = hasMem ? fmtSignedBytes(a.netMemSigned / Math.max(1, a.callCount)) : "N/A";
      const memMetaHtml = hasMem
        ? `<span>Net Mem: <strong class="${memSignClass(a.netMemSigned)}">${fmtSignedBytes(a.netMemSigned)}</strong></span>` +
          `<span>Self Mem: <strong class="${memSignClass(a.selfMemSigned)}">${fmtSignedBytes(a.selfMemSigned)}</strong></span>` +
          `<span>Avg Net/Call: <strong>${avgMemStr}</strong></span>` +
          `<span>Subtree Growth: <strong class="${a.subtreeGrowth > 0 ? "mem-growth" : "delta-neutral"}">${fmtGrowthBytes(a.subtreeGrowth)}</strong></span>` +
          `<span>Subtree Released: <strong class="${a.subtreeReleased > 0 ? "mem-released" : "delta-neutral"}">${fmtReleasedBytes(a.subtreeReleased)}</strong></span>`
        : `<span>Memory: <strong class="muted">N/A</strong></span>`;
      const metricTag =
        effMetric === "mem_growth"
          ? `<span class="badge badge-warn">Growth ${pct}%</span>`
          : effMetric === "mem_released"
            ? `<span class="badge badge-ok">Released ${pct}%</span>`
            : "";

      el.className = "span-inspector";
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <span class="badge badge-accent">Aggregated ×${a.callCount}</span>
            ${metricTag}
            ${a.unclosed ? '<span class="badge badge-warn">partial / unclosed</span>' : ""}
            <span>${esc(sym.name)}</span>
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm btn-primary" data-insp-act="zoom">Zoom (F)</button>
            <button class="btn btn-sm" data-insp-act="find-in-timeline">Find in Timeline</button>
            ${sym.filename ? '<button class="btn btn-sm" data-insp-act="copy-loc">Copy Path</button>' : ""}
            <button class="btn btn-sm" data-insp-act="close">Close</button>
          </div>
        </div>
        ${buildAggBreadcrumbHtml(a.id)}
        <div class="inspector-meta">
          <span>Origin: <strong>${esc(loc)}</strong></span>
          <span>Total Wall: <strong>${fmtDur(a.totalWallNs)}${effMetric === "time" ? ` (${pct}%)` : ""}</strong></span>
          <span>Total Obs Self: <strong>${fmtDur(a.totalSelfNs)}</strong></span>
          <span>Avg/Call: <strong>${fmtDur(avgNs)}</strong></span>
          ${memMetaHtml}
        </div>
        ${hasMem ? OBSERVER_MEM_NOTE_HTML : ""}`;
      return;
    }

    if (state.selectedSpan.type === "php") {
      const n = state.nodesById.get(state.selectedSpan.nodeId);
      if (!n) {
        el.classList.add("hidden");
        return;
      }
      const sym = d.symbols[String(n.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
      const loc = sym.filename ? `${sym.filename}:${sym.line}` : "(internal)";
      const hasMem = Boolean(d.analysis && d.analysis.has_memory);
      const badges = [];
      if (n.fiber_id > 0) badges.push(`<span class="badge badge-accent">fiber=${n.fiber_id}</span>`);
      if ((n.flags & 1) !== 0) badges.push('<span class="badge badge-muted">internal</span>');
      if ((n.flags & 2) !== 0) badges.push('<span class="badge badge-err">unwound</span>');
      if (n.unclosed) badges.push('<span class="badge badge-warn">unclosed</span>');

      const memMetaHtml = hasMem
        ? `<span>Net Mem: <strong class="${memSignClass(n.net_memory_bytes)}">${fmtSignedBytes(n.net_memory_bytes)}</strong></span>` +
          `<span>Self Mem: <strong class="${memSignClass(n.self_memory_bytes)}">${fmtSignedBytes(n.self_memory_bytes)}</strong></span>`
        : `<span>Net Mem: <strong class="muted">N/A</strong></span>` +
          `<span>Self Mem: <strong class="muted">N/A</strong></span>`;

      el.className = `span-inspector${(n.flags & 2) !== 0 ? " is-error" : ""}`;
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <span>${esc(sym.name)}</span>
            ${badges.join(" ")}
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm btn-primary" data-insp-act="zoom">Zoom (F)</button>
            <button class="btn btn-sm" data-insp-act="jump-tree">Call Tree</button>
            ${sym.filename ? '<button class="btn btn-sm" data-insp-act="copy-loc">Copy Path</button>' : ""}
            <button class="btn btn-sm" data-insp-act="close">Close</button>
          </div>
        </div>
        ${buildPhpBreadcrumbHtml(n.id)}
        <div class="inspector-meta">
          <span>Origin: <strong>${esc(loc)}</strong></span>
          <span>Start: <strong>${fmtMs(n.start_ns)} ms</strong></span>
          <span>Wall: <strong>${fmtDur(n.wall_ns)}</strong></span>
          <span>Active: <strong>${fmtDur(n.active_ns)}</strong></span>
          <span>Obs Self: <strong>${fmtDur(n.observed_self_ns)}</strong></span>
          ${n.suspended_ns > 0 ? `<span>Susp: <strong>${fmtDur(n.suspended_ns)}</strong></span>` : ""}
          ${n.unobserved_ns > 0 ? `<span>Unobs: <strong>${fmtDur(n.unobserved_ns)}</strong></span>` : ""}
          ${memMetaHtml}
        </div>
        ${hasMem ? OBSERVER_MEM_NOTE_HTML : ""}`;
      return;
    }

    if (state.selectedSpan.type === "sql") {
      const q = (d.queries || [])[state.selectedSpan.queryIdx];
      if (!q) {
        el.classList.add("hidden");
        return;
      }
      const loc = q.origin_file
        ? `${q.origin_file}:${q.origin_line}` + (q.origin_func ? ` (${q.origin_func})` : "")
        : "(unknown origin)";
      const errBadge = q.error ? '<span class="badge badge-err">error</span>' : "";
      const caller = findEnclosingPhpNodeForSql(q);
      let sqlCrumbHtml = "";
      if (caller) {
        const chain = [];
        let cur = caller.id;
        while (cur !== undefined && cur !== null) {
          const n = state.nodesById.get(cur);
          if (!n) break;
          chain.push(n);
          cur = state.parentById.get(cur);
        }
        chain.reverse();
        const parts = chain.map((n) => {
          const sym = d.symbols[String(n.symbol_id)];
          return `<button class="crumb-btn" data-crumb-node="${n.id}" title="${esc(sym ? sym.name : "")}">${esc(shortSymbolName(sym ? sym.name : "<unknown>"))}</button>`;
        });
        parts.push(`<span class="crumb-current">SQL #${state.selectedSpan.queryIdx + 1}</span>`);
        sqlCrumbHtml = `<div class="inspector-breadcrumbs">${parts.join('<span class="crumb-sep">&rsaquo;</span>')}</div>`;
      }

      el.className = `span-inspector ${q.error ? "is-error" : "is-sql"}`;
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <span class="badge badge-ok">SQL #${state.selectedSpan.queryIdx + 1} · ${esc(q.op)}</span>
            ${renderSqlDriverBadge(q.driver)}
            ${errBadge}
            <span class="muted">${esc(loc)}</span>
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm btn-primary" data-insp-act="zoom">Zoom (F)</button>
            <button class="btn btn-sm" data-insp-act="copy-sql">Copy SQL</button>
            <button class="btn btn-sm" data-insp-act="jump-db">Database</button>
            <button class="btn btn-sm" data-insp-act="close">Close</button>
          </div>
        </div>
        ${sqlCrumbHtml}
        <div class="inspector-meta">
          <span>Start: <strong>${fmtMs(q.start_ns)} ms</strong></span>
          <span>Duration: <strong>${fmtDur(q.duration_ns)}</strong></span>
        </div>
        <div class="inspector-sql-box">${esc(q.sql)}</div>`;
      return;
    }

    if (state.selectedSpan.type === "http") {
      const h = (d.http_requests || [])[state.selectedSpan.httpIdx];
      if (!h) {
        el.classList.add("hidden");
        return;
      }
      const loc = h.origin_file
        ? `${h.origin_file}:${h.origin_line}` + (h.origin_func ? ` (${h.origin_func})` : "")
        : "(unknown origin)";
      const statusBadge = renderHttpStatusHtml(h);
      const extraBadges = [];
      if (h.async) {
        extraBadges.push('<span class="badge badge-accent">async</span>');
      }
      if (h.redirect_count > 0) {
        extraBadges.push(`<span class="badge badge-warn">${h.redirect_count} redir</span>`);
      }
      if (h.connection_reused) {
        extraBadges.push('<span class="badge badge-ok">conn reused</span>');
      }
      if (h.handle_reused) {
        extraBadges.push('<span class="badge badge-muted">handle reused</span>');
      }

      const caller = findEnclosingPhpNodeForSql(h);
      let httpCrumbHtml = "";
      if (caller) {
        const chain = [];
        let cur = caller.id;
        while (cur !== undefined && cur !== null) {
          const n = state.nodesById.get(cur);
          if (!n) break;
          chain.push(n);
          cur = state.parentById.get(cur);
        }
        chain.reverse();
        const parts = chain.map((n) => {
          const sym = d.symbols[String(n.symbol_id)];
          return `<button class="crumb-btn" data-crumb-node="${n.id}" title="${esc(sym ? sym.name : "")}">${esc(shortSymbolName(sym ? sym.name : "<unknown>"))}</button>`;
        });
        parts.push(`<span class="crumb-current">HTTP #${state.selectedSpan.httpIdx + 1}</span>`);
        httpCrumbHtml = `<div class="inspector-breadcrumbs">${parts.join('<span class="crumb-sep">&rsaquo;</span>')}</div>`;
      }

      const phaseTotal = Math.max(
        1,
        h.duration_ns,
        h.dns_ns + h.connect_ns + h.tls_ns + h.ttfb_ns + h.download_ns
      );
      const phaseSum = h.dns_ns + h.connect_ns + h.tls_ns + h.ttfb_ns + h.download_ns;
      const otherNs = Math.max(0, h.duration_ns - phaseSum);
      const pctOf = (ns) => ((ns * 100) / phaseTotal).toFixed(2);

      el.className = `span-inspector ${h.error ? "is-error" : "is-http"}`;
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <span class="method-tag">${esc(h.method)}</span>
            <strong>${esc(h.host)}${esc(h.path)}</strong>
            ${statusBadge}
            ${extraBadges.join(" ")}
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm btn-primary" data-insp-act="zoom">Zoom (F)</button>
            <button class="btn btn-sm" data-insp-act="jump-net">Network</button>
            <button class="btn btn-sm" data-insp-act="close">Close</button>
          </div>
        </div>
        ${httpCrumbHtml}
        <div class="http-phase-bar" title="DNS / TCP Connect / TLS / TTFB / Download">
          ${h.dns_ns > 0 ? `<div class="wf-seg wf-dns" style="width:${pctOf(h.dns_ns)}%"></div>` : ""}
          ${h.connect_ns > 0 ? `<div class="wf-seg wf-conn" style="width:${pctOf(h.connect_ns)}%"></div>` : ""}
          ${h.tls_ns > 0 ? `<div class="wf-seg wf-tls" style="width:${pctOf(h.tls_ns)}%"></div>` : ""}
          ${h.ttfb_ns > 0 ? `<div class="wf-seg wf-ttfb" style="width:${pctOf(h.ttfb_ns)}%"></div>` : ""}
          ${h.download_ns > 0 ? `<div class="wf-seg wf-dl" style="width:${pctOf(h.download_ns)}%"></div>` : ""}
          ${otherNs > 0 ? `<div class="wf-seg wf-other" style="width:${pctOf(otherNs)}%"></div>` : ""}
        </div>
        <div class="http-breakdown-grid">
          <div class="http-phase-row"><span class="phase-lbl"><i class="wf-dot wf-dns"></i>DNS Lookup</span><strong>${fmtDur(h.dns_ns)}</strong></div>
          <div class="http-phase-row"><span class="phase-lbl"><i class="wf-dot wf-conn"></i>TCP Connect</span><strong>${fmtDur(h.connect_ns)}</strong></div>
          <div class="http-phase-row"><span class="phase-lbl"><i class="wf-dot wf-tls"></i>TLS Handshake</span><strong>${fmtDur(h.tls_ns)}</strong></div>
          <div class="http-phase-row"><span class="phase-lbl"><i class="wf-dot wf-ttfb"></i>Waiting (TTFB)</span><strong>${fmtDur(h.ttfb_ns)}</strong></div>
          <div class="http-phase-row"><span class="phase-lbl"><i class="wf-dot wf-dl"></i>Download</span><strong>${fmtDur(h.download_ns)}</strong></div>
          <div class="http-phase-row"><span class="phase-lbl">Total</span><strong>${fmtDur(h.duration_ns)}</strong></div>
        </div>
        <div class="inspector-meta">
          <span>Start: <strong>${fmtMs(h.start_ns)} ms</strong></span>
          <span>Transfer: <strong>&uarr; ${fmtBytes(h.upload_bytes)} / &darr; ${fmtBytes(h.download_bytes)}</strong></span>
          <span>Origin: <strong>${esc(loc)}</strong></span>
        </div>`;
      return;
    }

    if (state.selectedSpan.type === "err") {
      const er = (d.errors || [])[state.selectedSpan.errIdx];
      if (!er) {
        el.classList.add("hidden");
        return;
      }
      const loc = er.origin_file
        ? `${er.origin_file}:${er.origin_line}` + (er.origin_func ? ` (${er.origin_func})` : "")
        : er.file
          ? `${er.file}:${er.line}`
          : "(unknown origin)";
      const badges = [errorSeverityBadgeHtml(er)];
      if (er.uncaught) badges.push('<span class="badge badge-err">UNCAUGHT</span>');
      if (er.suppressed) badges.push('<span class="badge badge-muted">suppressed</span>');
      if ((er.rethrow_count || 0) > 0) {
        badges.push(`<span class="badge badge-warn">rethrown ×${er.rethrow_count}</span>`);
      }

      el.className = `span-inspector ${er.uncaught || er.severity === "fatal" ? "is-error" : ""}`;
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <strong>${esc(er.type)}</strong>
            ${badges.join(" ")}
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm" data-insp-act="jump-errors">Errors Tab</button>
            ${er.stack_trace ? '<button class="btn btn-sm" data-insp-act="copy-err-stack">Copy Stack</button>' : ""}
            <button class="btn btn-sm" data-insp-act="close">Close</button>
          </div>
        </div>
        <div class="inspector-meta">
          <span>Time: <strong>${fmtMs(er.timestamp_ns)} ms</strong></span>
          <span>Origin: <strong>${esc(loc)}</strong></span>
          ${er.file && er.file !== er.origin_file ? `<span>Thrown at: <strong>${esc(er.file)}:${er.line}</strong></span>` : ""}
        </div>
        ${er.message ? `<div class="err-msg">${esc(er.message)}</div>` : ""}
        ${er.stack_trace ? `<pre class="err-stack-pre">${esc(er.stack_trace.trim())}</pre>` : ""}`;
      return;
    }

    if (state.selectedSpan.type === "redis") {
      const rc = (d.redis_commands || [])[state.selectedSpan.redisIdx];
      if (!rc) {
        el.classList.add("hidden");
        return;
      }
      const loc = rc.origin_file
        ? `${rc.origin_file}:${rc.origin_line}` + (rc.origin_func ? ` (${rc.origin_func})` : "")
        : "(unknown origin)";
      const badges = [
        `<span class="badge badge-redis">${esc(rc.client || "redis")}</span>`,
      ];
      if (rc.error) badges.push('<span class="badge badge-err">error</span>');
      if (rc.pipeline) {
        badges.push(
          `<span class="badge badge-accent">pipeline${rc.batch_size > 0 ? ` ×${rc.batch_size}` : ""}</span>`
        );
      }
      if (rc.hit) badges.push('<span class="badge badge-ok">HIT</span>');
      if (rc.miss) badges.push('<span class="badge badge-warn">MISS</span>');
      if (rc.write) badges.push('<span class="badge badge-muted">write</span>');
      else if (rc.read) badges.push('<span class="badge badge-muted">read</span>');

      const caller = findEnclosingPhpNodeForSql(rc);
      let redisCrumbHtml = "";
      if (caller) {
        const chain = [];
        let cur = caller.id;
        while (cur !== undefined && cur !== null) {
          const n = state.nodesById.get(cur);
          if (!n) break;
          chain.push(n);
          cur = state.parentById.get(cur);
        }
        chain.reverse();
        const parts = chain.map((n) => {
          const sym = d.symbols[String(n.symbol_id)];
          return `<button class="crumb-btn" data-crumb-node="${n.id}" title="${esc(sym ? sym.name : "")}">${esc(shortSymbolName(sym ? sym.name : "<unknown>"))}</button>`;
        });
        parts.push(`<span class="crumb-current">Redis #${state.selectedSpan.redisIdx + 1}</span>`);
        redisCrumbHtml = `<div class="inspector-breadcrumbs">${parts.join('<span class="crumb-sep">&rsaquo;</span>')}</div>`;
      }

      el.className = `span-inspector ${rc.error ? "is-error" : "is-redis"}`;
      el.innerHTML = `
        <div class="inspector-top">
          <div class="inspector-title">
            <strong>${esc(rc.command)}</strong>
            ${rc.key_pattern ? `<span class="mono">${esc(rc.key_pattern)}</span>` : ""}
            ${badges.join(" ")}
          </div>
          <div class="inspector-actions">
            <button class="btn btn-sm btn-primary" data-insp-act="zoom">Zoom (F)</button>
            <button class="btn btn-sm" data-insp-act="jump-redis">Redis Tab</button>
            <button class="btn btn-sm" data-insp-act="close">Close</button>
          </div>
        </div>
        ${redisCrumbHtml}
        <div class="inspector-meta">
          <span>Start: <strong>${fmtMs(rc.start_ns)} ms</strong></span>
          <span>Duration: <strong>${fmtDur(rc.duration_ns)}</strong></span>
          ${rc.host ? `<span>Host: <strong>${esc(rc.host)}</strong> (db ${rc.db_index || 0})</span>` : ""}
          ${rc.key_count > 1 ? `<span>Keys: <strong>${rc.key_count}</strong></span>` : ""}
          <span>Origin: <strong>${esc(loc)}</strong></span>
        </div>`;
    }
  }

  // ---- Redis Tab (CK21) ----

  function renderRedisStatusBadges(rc) {
    const parts = [];
    if (rc.error) parts.push('<span class="badge badge-err">error</span>');
    if (rc.pipeline) {
      parts.push(
        `<span class="badge badge-accent">pipeline${rc.batch_size > 0 ? ` ×${rc.batch_size}` : ""}</span>`
      );
    }
    if (rc.hit) parts.push('<span class="badge badge-ok">HIT</span>');
    else if (rc.miss) parts.push('<span class="badge badge-warn">MISS</span>');
    else if (!rc.error && !rc.pipeline) {
      parts.push(`<span class="badge badge-muted">${rc.write ? "write" : rc.read ? "read" : "ok"}</span>`);
    }
    return parts.join(" ");
  }

  function renderRedis() {
    const d = state.detail;
    if (!d || !els.redisListBody) return;
    const cmds = d.redis_commands || [];
    const groups = d.redis_groups || [];
    const a = d.analysis || {};

    const filterLabels = {
      all: "All",
      repeated: "Repeated",
      miss: "Misses",
      error: "Errors",
      pipeline: "Pipelines",
    };
    if (!cmds.length || a.has_redis_capture === false) {
      state.redisFilter = "all";
      if (els.redisFilterChips) {
        els.redisFilterChips.querySelectorAll(".chip").forEach((btn) => {
          const k = btn.dataset.redisFilter;
          btn.textContent = filterLabels[k];
          btn.classList.toggle("active", k === "all");
        });
      }
    }

    if (a.has_redis_capture === false) {
      els.redisSummary.innerHTML = "";
      els.redisAlerts.innerHTML = `<div class="alert-card alert-dup"><strong>Redis capture unavailable:</strong> this trace uses <code>.itrace v${esc(String(a.trace_version || "?"))}</code>; Redis instrumentation requires <code>.itrace v6+</code>.</div>`;
      els.redisGroupsWrap.classList.add("hidden");
      els.redisGroupsBody.innerHTML = "";
      els.redisListBody.innerHTML =
        '<tr><td colspan="8" class="muted">Redis capture not supported in pre-v6 traces.</td></tr>';
      return;
    }

    if (cmds.length === 0) {
      els.redisSummary.innerHTML = "";
      els.redisAlerts.innerHTML = "";
      els.redisGroupsWrap.classList.add("hidden");
      els.redisGroupsBody.innerHTML = "";
      els.redisListBody.innerHTML =
        '<tr><td colspan="8" class="muted">No Redis commands (phpredis / Predis) recorded for this request.</td></tr>';
      return;
    }

    const totalCmds = a.total_redis_commands || cmds.length;
    const totalNs = a.total_redis_ns || 0;
    const hits = a.redis_hits || 0;
    const misses = a.redis_misses || 0;
    const lookups = hits + misses;
    const hitRateHtml =
      lookups > 0 && a.redis_hit_rate_pct !== null && a.redis_hit_rate_pct !== undefined
        ? `<span class="${a.redis_hit_rate_pct < 50 ? "delta-worse" : "delta-better"}">${Number(a.redis_hit_rate_pct).toFixed(1)}%</span> <span class="muted">(${hits}/${lookups})</span>`
        : '<span class="muted">N/A</span>';

    els.redisSummary.innerHTML = `
      <div class="kpi"><div class="kpi-label">Commands</div><div class="kpi-value">${totalCmds}</div></div>
      <div class="kpi"><div class="kpi-label">Total Time</div><div class="kpi-value">${fmtDur(totalNs)}</div></div>
      <div class="kpi"><div class="kpi-label">Cache Hit Rate</div><div class="kpi-value">${hitRateHtml}</div></div>
      <div class="kpi"><div class="kpi-label">Read / Write</div><div class="kpi-value">${a.redis_reads || 0} / ${a.redis_writes || 0}</div></div>
      <div class="kpi"><div class="kpi-label">Pipelines</div><div class="kpi-value">${a.redis_pipelines || 0}</div></div>
      <div class="kpi"><div class="kpi-label">Errors</div><div class="kpi-value ${(a.redis_errors || 0) > 0 ? "delta-worse" : ""}">${a.redis_errors || 0}</div></div>`;

    const alerts = groups.filter((g) => g.error_count > 0 || g.is_repeated || g.is_slow || g.is_dangerous);
    els.redisAlerts.innerHTML = alerts
      .map((g) => {
        const isSevere = g.error_count > 0 || g.is_dangerous;
        const cls = isSevere ? "db-alert-card n-plus-one" : "db-alert-card";
        const tags = [`<span class="badge badge-redis">${esc(g.client || "redis")}</span>`];
        if (g.error_count > 0) {
          tags.push(`<span class="badge badge-err">${g.error_count} Error${g.error_count === 1 ? "" : "s"}</span>`);
        }
        if (g.is_dangerous) {
          tags.push('<span class="badge badge-err">Blocking Command</span>');
        }
        if (g.is_repeated) {
          tags.push(`<span class="badge badge-warn">Repeated ×${g.count}</span>`);
        }
        if (g.is_slow) {
          tags.push('<span class="badge badge-warn">Slow</span>');
        }
        const origin = g.origin_file
          ? `${g.origin_file}:${g.origin_line}` + (g.origin_func ? ` (${g.origin_func})` : "")
          : "(unknown origin)";
        return `
          <div class="${cls}">
            <div class="db-alert-head">
              <div>${tags.join(" ")} <strong>${esc(g.command)}${g.key_pattern ? ` ${esc(g.key_pattern)}` : ""}</strong></div>
              <div>Total: ${fmtDur(g.total_ns)} · Max: ${fmtDur(g.max_ns)}</div>
            </div>
            <div class="db-alert-origin"><span>Origin: ${esc(origin)}</span></div>
          </div>`;
      })
      .join("");

    if (groups.length > 0) {
      els.redisGroupsWrap.classList.remove("hidden");
      els.redisGroupsBody.innerHTML = groups
        .map((g, gIdx) => {
          const origin = g.origin_file ? `${g.origin_file}:${g.origin_line}` : "-";
          const badges = [];
          if (g.is_dangerous) badges.push('<span class="badge badge-err">blocking</span>');
          if (g.is_repeated) badges.push('<span class="badge badge-warn">rep</span>');
          if (g.is_slow) badges.push('<span class="badge badge-warn">slow</span>');
          if (g.error_count > 0) badges.push(`<span class="badge badge-err">${g.error_count} err</span>`);
          const hm =
            g.hit_count > 0 || g.miss_count > 0
              ? `<span class="delta-better">${g.hit_count}H</span> / <span class="delta-worse">${g.miss_count}M</span>`
              : '<span class="muted">-</span>';
          return `
            <tr class="clickable-row" data-redis-group-idx="${gIdx}" title="Click to zoom to this Redis command group on Timeline">
              <td class="num"><strong>${g.count}</strong> ${badges.join(" ")}</td>
              <td><span class="badge badge-redis">${esc(g.client || "redis")}</span></td>
              <td class="mono"><strong>${esc(g.command)}</strong></td>
              <td class="mono" title="${esc(g.key_pattern || "")}">${esc(g.key_pattern || "-")}</td>
              <td class="num"><strong>${fmtDur(g.total_ns)}</strong></td>
              <td class="num">${fmtDur(g.max_ns)}</td>
              <td>${hm}</td>
              <td title="${esc(g.origin_func || "")}">${esc(origin)}</td>
            </tr>`;
        })
        .join("");
    } else {
      els.redisGroupsWrap.classList.add("hidden");
      els.redisGroupsBody.innerHTML = "";
    }

    const repeatedIdxSet = new Set();
    for (const g of groups) {
      if (g.is_repeated && g.redis_indices) {
        for (const ri of g.redis_indices) repeatedIdxSet.add(ri);
      }
    }

    const filterCounts = {
      all: cmds.length,
      repeated: repeatedIdxSet.size,
      miss: cmds.filter((c) => Boolean(c.miss)).length,
      error: cmds.filter((c) => Boolean(c.error)).length,
      pipeline: cmds.filter((c) => Boolean(c.pipeline)).length,
    };
    if (state.redisFilter !== "all" && (filterCounts[state.redisFilter] || 0) === 0) {
      state.redisFilter = "all";
    }
    if (els.redisFilterChips) {
      els.redisFilterChips.querySelectorAll(".chip").forEach((btn) => {
        const k = btn.dataset.redisFilter;
        const c = filterCounts[k] || 0;
        btn.textContent = k === "all" || c === 0 ? filterLabels[k] : `${filterLabels[k]} (${c})`;
        btn.classList.toggle("active", state.redisFilter === k);
      });
    }

    const visible = [];
    for (let i = 0; i < cmds.length; i++) {
      const rc = cmds[i];
      if (state.redisFilter === "repeated" && !repeatedIdxSet.has(i)) continue;
      if (state.redisFilter === "miss" && !rc.miss) continue;
      if (state.redisFilter === "error" && !rc.error) continue;
      if (state.redisFilter === "pipeline" && !rc.pipeline) continue;
      visible.push({ rc, idx: i });
    }

    if (visible.length === 0) {
      els.redisListBody.innerHTML =
        '<tr><td colspan="8" class="muted">No Redis commands match this filter.</td></tr>';
      return;
    }

    els.redisListBody.innerHTML = visible
      .map(({ rc, idx }) => {
        const origin = rc.origin_file ? `${rc.origin_file}:${rc.origin_line}` : "-";
        const hl = state.highlightedRedisIndices.has(idx) ? " row-highlight" : "";
        return `
          <tr class="clickable-row${hl}" data-redis-idx="${idx}" title="Click to zoom to this Redis command on Timeline">
            <td class="num">${idx + 1}</td>
            <td class="num">${fmtMs(rc.start_ns)}</td>
            <td class="num"><strong>${fmtDur(rc.duration_ns)}</strong></td>
            <td><span class="badge badge-redis">${esc(rc.client || "redis")}</span></td>
            <td class="mono"><strong>${esc(rc.command)}</strong></td>
            <td class="mono" title="${esc(rc.key_pattern || "")}">${esc(rc.key_pattern || "-")}${rc.key_count > 1 ? ` <span class="muted">(${rc.key_count} keys)</span>` : ""}</td>
            <td>${renderRedisStatusBadges(rc)}</td>
            <td title="${esc(rc.origin_func || "")}">${esc(origin)}</td>
          </tr>`;
      })
      .join("");
  }

  // ---- Errors & Exceptions Tab (CK20) ----

  function errorSeverityBadgeHtml(er) {
    const sev = er.severity || "error";
    if (sev === "fatal") return '<span class="badge badge-err">FATAL</span>';
    if (sev === "error") return '<span class="badge badge-err">ERROR</span>';
    if (sev === "warning") return '<span class="badge badge-warn">WARNING</span>';
    if (sev === "deprecation") return '<span class="badge badge-dep">DEPRECATED</span>';
    return '<span class="badge badge-muted">NOTICE</span>';
  }

  function renderErrors() {
    const d = state.detail;
    if (!d || !els.errListBody) return;
    const errors = d.errors || [];
    const groups = d.error_groups || [];
    const a = d.analysis || {};

    if (a.has_error_capture === false) {
      els.errSummary.innerHTML = "";
      els.errAlerts.innerHTML = `<div class="alert-card alert-dup"><strong>Error capture unavailable:</strong> this trace uses <code>.itrace v${esc(String(a.trace_version || "?"))}</code>; exception and PHP error instrumentation requires <code>.itrace v5+</code>.</div>`;
      els.errListBody.innerHTML =
        '<tr><td colspan="7" class="muted">Error capture not supported in pre-v5 traces.</td></tr>';
      return;
    }

    if (errors.length === 0) {
      els.errSummary.innerHTML = "";
      els.errAlerts.innerHTML = "";
      els.errListBody.innerHTML =
        '<tr><td colspan="7" class="muted">No exceptions or PHP errors captured in this request.</td></tr>';
      return;
    }

    els.errSummary.innerHTML = `
      <div class="kpi"><div class="kpi-label">Total</div><div class="kpi-value">${a.total_errors || errors.length}</div></div>
      <div class="kpi"><div class="kpi-label">Uncaught</div><div class="kpi-value ${(a.uncaught_count || 0) > 0 ? "delta-worse" : ""}">${a.uncaught_count || 0}</div></div>
      <div class="kpi"><div class="kpi-label">Caught Exceptions</div><div class="kpi-value">${a.caught_count || 0}</div></div>
      <div class="kpi"><div class="kpi-label">Warnings</div><div class="kpi-value ${(a.warning_count || 0) > 0 ? "delta-worse" : ""}">${a.warning_count || 0}</div></div>
      <div class="kpi"><div class="kpi-label">Deprecations</div><div class="kpi-value">${a.deprecation_count || 0}</div></div>
      <div class="kpi"><div class="kpi-label">Suppressed (@)</div><div class="kpi-value muted">${a.suppressed_count || 0}</div></div>`;

    const alertGroups = groups.filter(
      (g) => g.uncaught_count > 0 || g.severity === "fatal" || g.is_repeated
    );
    els.errAlerts.innerHTML = alertGroups
      .map((g) => {
        const effFile = g.origin_file || g.file || "";
        const effLine = g.origin_file ? g.origin_line : g.line;
        const loc = effFile ? `${effFile}:${effLine}${g.origin_func ? ` (${g.origin_func})` : ""}` : "";
        const cls = g.uncaught_count > 0 || g.severity === "fatal" ? "alert-card alert-n1" : "alert-card alert-dup";
        const tag =
          g.uncaught_count > 0
            ? '<span class="badge badge-err">UNCAUGHT</span>'
            : g.severity === "fatal"
              ? '<span class="badge badge-err">FATAL</span>'
              : `<span class="badge badge-warn">REPEATED ×${g.count}</span>`;
        return `
          <div class="${cls}">
            <div class="alert-head">
              ${tag}
              <strong>${esc(g.type)}</strong>
              <span class="muted">${g.count}× · ${esc(loc)}</span>
            </div>
            ${g.sample_message ? `<div class="err-msg">${esc(g.sample_message)}</div>` : ""}
          </div>`;
      })
      .join("");

    els.errListBody.innerHTML = errors
      .map((er, idx) => {
        const effFile = er.origin_file || er.file || "";
        const effLine = er.origin_file ? er.origin_line : er.line;
        const loc = effFile ? `${effFile}:${effLine}` : "-";
        const hi = state.highlightedErrorIndices.has(idx) ? " row-highlight" : "";
        const suppCls = er.suppressed ? " err-row-suppressed" : "";
        const extraTags = [];
        if (er.uncaught) extraTags.push('<span class="badge badge-err">uncaught</span>');
        if (er.suppressed) extraTags.push('<span class="badge badge-muted">@suppressed</span>');
        if ((er.rethrow_count || 0) > 0) {
          extraTags.push(`<span class="badge badge-warn">rethrow ×${er.rethrow_count}</span>`);
        }
        const stackHtml = er.stack_trace
          ? `<details class="err-stack-details"><summary>Stack trace</summary><pre class="err-stack-pre">${esc(er.stack_trace.trim())}</pre></details>`
          : "";
        return `
          <tr class="clickable-row${hi}${suppCls}" data-err-idx="${idx}" title="Click to jump to timestamp on Timeline">
            <td class="num">${idx + 1}</td>
            <td class="num">${fmtMs(er.timestamp_ns)}</td>
            <td>${errorSeverityBadgeHtml(er)} ${extraTags.join(" ")}</td>
            <td class="mono">${esc(er.type)}</td>
            <td title="${esc(er.origin_func || "")}">${esc(loc)}${er.origin_func ? `<span class="sym-file">${esc(er.origin_func)}</span>` : ""}</td>
            <td><div class="err-msg">${esc(er.message || "(no message)")}</div>${stackHtml}</td>
            <td class="sticky-action">${er.stack_trace ? `<button class="btn btn-xs" data-copy-err="${idx}">Copy</button>` : ""}</td>
          </tr>`;
      })
      .join("");
  }

  // ---- Network Tab ----

  function buildWaterfallBarHtml(h, totalDurNs) {
    const reqStartPct = clamp((h.start_ns * 100) / totalDurNs, 0, 100);
    const reqWidthPct = clamp((Math.max(1, h.duration_ns) * 100) / totalDurNs, 0.8, 100 - reqStartPct);
    const phaseSum = h.dns_ns + h.connect_ns + h.tls_ns + h.ttfb_ns + h.download_ns;
    const denom = Math.max(1, h.duration_ns, phaseSum);
    const seg = (ns, cls) =>
      ns > 0 ? `<span class="wf-seg ${cls}" style="width:${((ns * 100) / denom).toFixed(2)}%"></span>` : "";
    const otherNs = Math.max(0, h.duration_ns - phaseSum);
    const inner =
      phaseSum > 0
        ? seg(h.dns_ns, "wf-dns") +
          seg(h.connect_ns, "wf-conn") +
          seg(h.tls_ns, "wf-tls") +
          seg(h.ttfb_ns, "wf-ttfb") +
          seg(h.download_ns, "wf-dl") +
          seg(otherNs, "wf-other")
        : `<span class="wf-seg ${h.error ? "wf-conn" : "wf-dl"}" style="width:100%"></span>`;
    const tip = `Start ${fmtMs(h.start_ns)}ms · DNS ${fmtDur(h.dns_ns)} · TCP ${fmtDur(h.connect_ns)} · TLS ${fmtDur(h.tls_ns)} · TTFB ${fmtDur(h.ttfb_ns)} · DL ${fmtDur(h.download_ns)} · Total ${fmtDur(h.duration_ns)}`;
    return `<div class="wf-track" title="${esc(tip)}"><div class="wf-bar" style="left:${reqStartPct.toFixed(2)}%;width:${reqWidthPct.toFixed(2)}%">${inner}</div></div>`;
  }

  function renderNetwork() {
    const d = state.detail;
    if (!d) return;
    const reqs = d.http_requests || [];
    const groups = d.http_groups || [];
    const a = d.analysis || {};

    const totalHttp = a.total_http_requests || reqs.length;
    const asyncHttp = a.async_http_requests || 0;
    const totalHttpNs = a.total_http_ns || 0;
    const httpWallNs = a.http_wall_ns !== undefined ? a.http_wall_ns : totalHttpNs;
    const maxConc = a.http_max_concurrency || (totalHttp > 0 ? 1 : 0);
    const upBytes = a.total_http_upload_bytes || 0;
    const dlBytes = a.total_http_download_bytes || 0;
    const errCount = a.http_errors || 0;
    const repGroups = a.repeated_http_groups || 0;

    const overlapRatio =
      httpWallNs > 0 && totalHttpNs > httpWallNs
        ? ` (${(totalHttpNs / httpWallNs).toFixed(1)}× overlap)`
        : "";
    const wallSub =
      totalHttpNs > httpWallNs
        ? `<div class="kpi-delta neutral" title="Sum of individual transfer spans divided by merged wall time (includes libcurl connection-pool queueing)">Sum: ${fmtDur(totalHttpNs)}${overlapRatio}</div>`
        : "";
    const reqVal =
      asyncHttp > 0
        ? `${totalHttp} <span class="badge badge-accent">${asyncHttp} async</span>`
        : String(totalHttp);
    const concVal =
      maxConc > 1
        ? `<span class="badge badge-accent" title="Peak overlapping in-flight transfers (includes libcurl connection-pool queueing)">&times;${maxConc} in-flight</span>`
        : String(maxConc);

    els.netSummary.innerHTML = [
      ["HTTP Requests", reqVal, ""],
      ["HTTP Wall Time", fmtDur(httpWallNs), wallSub],
      ["Peak In-Flight", concVal, ""],
      ["Transferred", `&uarr; ${fmtBytes(upBytes)} / &darr; ${fmtBytes(dlBytes)}`, ""],
      [
        "HTTP Errors",
        errCount > 0
          ? `<span class="badge badge-err">${errCount}</span>`
          : '<span class="badge badge-ok">0</span>',
        "",
      ],
      [
        "Repeated Calls",
        repGroups > 0
          ? `<span class="badge badge-warn">${repGroups} group${repGroups === 1 ? "" : "s"}</span>`
          : '<span class="badge badge-ok">clean</span>',
        "",
      ],
    ]
      .map(
        ([k, v, sub]) => `
        <div class="kpi">
          <div class="kpi-label">${k}</div>
          <div class="kpi-value">${v}</div>
          ${sub}
        </div>`
      )
      .join("");

    const alerts = groups.filter((g) => g.is_repeated || g.error_count > 0);
    if (alerts.length === 0) {
      els.netAlerts.innerHTML = "";
    } else {
      els.netAlerts.innerHTML = alerts
        .map((g) => {
          const isSevere = g.error_count > 0;
          const cls = isSevere ? "db-alert-card n-plus-one" : "db-alert-card";
          const tags = [];
          if (g.is_repeated) {
            tags.push('<span class="badge badge-warn">Repeated HTTP</span>');
          }
          if (g.error_count > 0) {
            tags.push(
              `<span class="badge badge-err">${g.error_count} ${g.error_count === 1 ? "Error" : "Errors"}</span>`
            );
          }
          const origin = g.origin_file
            ? `${g.origin_file}:${g.origin_line}` + (g.origin_func ? ` (${g.origin_func})` : "")
            : "(unknown origin)";
          return `
            <div class="${cls}">
              <div class="db-alert-head">
                <div>${tags.join(" ")} <strong>Called ${g.count} ${g.count === 1 ? "time" : "times"}</strong></div>
                <div>Total: ${fmtDur(g.total_ns)} · Max: ${fmtDur(g.max_ns)}</div>
              </div>
              <div class="db-alert-sql">${esc(g.method)} ${esc(g.host)}${esc(g.endpoint)}</div>
              <div class="db-alert-origin"><span>Origin: ${esc(origin)}</span></div>
            </div>`;
        })
        .join("");
    }

    if (groups.length > 0) {
      els.netGroupsWrap.classList.remove("hidden");
      els.netGroupsBody.innerHTML = groups
        .map((g, gIdx) => {
          const origin = g.origin_file ? `${g.origin_file}:${g.origin_line}` : "-";
          const badges = [];
          if (g.is_repeated) badges.push('<span class="badge badge-warn">rep</span>');
          if (g.error_count > 0) badges.push(`<span class="badge badge-err">${g.error_count} err</span>`);
          return `
            <tr class="net-row" data-http-group-idx="${gIdx}" title="Click to zoom to this endpoint group on Timeline">
              <td class="num"><strong>${g.count}</strong> ${badges.join(" ")}</td>
              <td><span class="method-tag">${esc(g.method)}</span></td>
              <td>${esc(g.host)}</td>
              <td class="net-target-cell" title="${esc(g.endpoint)}">${esc(g.endpoint)}</td>
              <td class="num"><strong>${fmtDur(g.total_ns)}</strong></td>
              <td class="num">${fmtDur(g.max_ns)}</td>
              <td class="num">&uarr;${fmtBytes(g.total_upload_bytes)} / &darr;${fmtBytes(g.total_download_bytes)}</td>
              <td title="${esc(g.origin_func || "")}">${esc(origin)}</td>
            </tr>`;
        })
        .join("");
    } else {
      els.netGroupsWrap.classList.add("hidden");
      els.netGroupsBody.innerHTML = "";
    }

    if (reqs.length === 0) {
      els.netWaterfallBody.innerHTML =
        '<tr><td colspan="8" class="muted">No outbound cURL HTTP requests recorded for this request.</td></tr>';
      return;
    }

    const totalDurNs = Math.max(1, d.summary.duration_ns || 1);
    els.netWaterfallBody.innerHTML = reqs
      .map((h, idx) => {
        const origin = h.origin_file ? `${h.origin_file}:${h.origin_line}` : "-";
        const statusHtml = renderHttpStatusHtml(h);
        const flags = [];
        if (h.async) flags.push('<span class="badge badge-accent" title="Async curl_multi">async</span>');
        if (h.redirect_count > 0) flags.push(`<span class="badge badge-warn">${h.redirect_count}r</span>`);
        if (h.connection_reused) flags.push('<span class="badge badge-ok" title="Connection reused">ka</span>');
        else if (h.handle_reused) flags.push('<span class="badge badge-muted" title="cURL handle reused">hr</span>');
        const target = `${h.host}${h.path}`;
        const hl = state.highlightedHttpIndices.has(idx) ? " row-highlight" : "";
        return `
          <tr class="net-row${hl}" data-http-idx="${idx}" title="Click to jump &amp; zoom to this HTTP request on Timeline">
            <td class="num">${idx + 1}</td>
            <td>${statusHtml} ${flags.join(" ")}</td>
            <td><span class="method-tag">${esc(h.method)}</span></td>
            <td class="net-target-cell" title="${esc(target)}">${esc(target)}</td>
            <td title="${esc(h.origin_func || "")}">${esc(origin)}</td>
            <td class="num">&uarr;${fmtBytes(h.upload_bytes)} / &darr;${fmtBytes(h.download_bytes)}</td>
            <td class="num"><strong>${fmtDur(h.duration_ns)}</strong></td>
            <td class="wf-col">${buildWaterfallBarHtml(h, totalDurNs)}</td>
          </tr>`;
      })
      .join("");
  }

  // ---- Database Tab ----

  function renderDatabase() {
    const d = state.detail;
    if (!d) return;
    const queries = d.queries || [];
    const groups = d.query_groups || [];

    const alerts = groups.filter((g) => g.is_n_plus_one || g.is_duplicate || g.error_count > 0);
    if (alerts.length === 0) {
      els.dbAlerts.innerHTML = "";
    } else {
      els.dbAlerts.innerHTML = alerts
        .map((g, gIdx) => {
          const isSevere = g.is_n_plus_one || g.error_count > 0;
          const cls = isSevere ? "db-alert-card n-plus-one" : "db-alert-card";
          const tags = [renderSqlDriverBadge(g.driver)];
          if (g.is_n_plus_one) {
            tags.push('<span class="badge badge-err">Potential N+1</span>');
          } else if (g.is_duplicate) {
            tags.push('<span class="badge badge-warn">Duplicate Query</span>');
          }
          if (g.error_count > 0) {
            tags.push(
              `<span class="badge badge-err">${g.error_count} ${g.error_count === 1 ? "SQL Error" : "SQL Errors"}</span>`
            );
          }
          const origin = g.origin_file
            ? `${g.origin_file}:${g.origin_line}` + (g.origin_func ? ` (${g.origin_func})` : "")
            : "(unknown origin)";
          return `
            <div class="${cls}">
              <div class="db-alert-head">
                <div>${tags.join(" ")} <strong>Executed ${g.count} ${g.count === 1 ? "time" : "times"}</strong></div>
                <div>Total: ${fmtMs(g.total_ns)} ms · Max: ${fmtMs(g.max_ns)} ms</div>
              </div>
              <div class="db-alert-sql">${esc(g.fingerprint)}</div>
              <div class="db-alert-origin">
                <span>Origin: ${esc(origin)}</span>
                <button class="btn btn-sm" data-copy-group="${gIdx}">Copy SQL</button>
              </div>
            </div>`;
        })
        .join("");
    }

    if (queries.length === 0) {
      els.dbQueriesBody.innerHTML =
        '<tr><td colspan="8" class="muted">No SQL queries (PDO / MySQLi) recorded for this request.</td></tr>';
      return;
    }

    els.dbQueriesBody.innerHTML = queries
      .map((q, idx) => {
        const origin = q.origin_file ? `${q.origin_file}:${q.origin_line}` : "-";
        const errTag = q.error ? ' <span class="badge badge-err">error</span>' : "";
        const hl = state.highlightedQueryIndices.has(idx) ? " row-highlight" : "";
        return `
          <tr class="db-query-row${hl}" data-query-idx="${idx}" title="Click to zoom to this query on Timeline">
            <td class="num">${idx + 1}</td>
            <td class="num">${fmtMs(q.start_ns)}</td>
            <td class="num"><strong>${fmtDur(q.duration_ns)}</strong></td>
            <td>${renderSqlDriverBadge(q.driver)}</td>
            <td>${esc(q.op)}${errTag}</td>
            <td title="${esc(q.origin_func || "")}">${esc(origin)}</td>
            <td class="sql-cell" title="${esc(q.sql)}">${esc(q.sql)}</td>
            <td class="sticky-action"><button class="btn btn-sm" data-copy-sql="${idx}">Copy</button></td>
          </tr>`;
      })
      .join("");
  }

  // ---- Hotspots Tab ----

  function renderHotspots() {
    const d = state.detail;
    if (!d) return;
    const hasMem = Boolean(d.analysis && d.analysis.has_memory);

    const noteParts = [];
    if (d.summary.mode === "always_on") {
      noteParts.push("always_on mode filters internal and /vendor/ calls; Obs Self includes filtered callees.");
    }
    if (hasMem) {
      noteParts.push(
        "Net/Self/Growth/Released memory columns are signed Zend memory deltas at observer FuncEnd (before local variable cleanup), not total allocated bytes."
      );
    } else {
      noteParts.push("Memory capture is disabled for this trace (memory columns show N/A).");
    }
    noteParts.push("Click any row to highlight on Timeline.");
    els.hotspotsNote.textContent = noteParts.join(" ");
    els.hotspotsNote.classList.remove("hidden");

    const rows = d.hotspots.map((h) => {
      const mb = state.symbolMemBreakdown.get(h.symbol_id);
      return {
        ...h,
        growth_memory_bytes: hasMem ? (mb ? mb.growth : 0) : null,
        released_memory_bytes: hasMem ? (mb ? mb.released : 0) : null,
      };
    });

    const isMemSort = [
      "net_memory_bytes",
      "self_memory_bytes",
      "growth_memory_bytes",
      "released_memory_bytes",
    ].includes(state.sortKey);

    rows.sort((a, b) => {
      if (isMemSort && !hasMem) {
        return (b.observed_self_ns ?? 0) - (a.observed_self_ns ?? 0);
      }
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
        const netCell = hasMem
          ? `<td class="num ${memSignClass(h.net_memory_bytes)}" title="Min: ${fmtSignedBytes(h.min_net_memory_bytes)} · Max: ${fmtSignedBytes(h.max_net_memory_bytes)}">${fmtSignedBytes(h.net_memory_bytes)}</td>`
          : '<td class="num muted">N/A</td>';
        const selfCell = hasMem
          ? `<td class="num ${memSignClass(h.self_memory_bytes)}">${fmtSignedBytes(h.self_memory_bytes)}</td>`
          : '<td class="num muted">N/A</td>';
        const growthCell = hasMem
          ? `<td class="num ${h.growth_memory_bytes > 0 ? "mem-growth" : "delta-neutral"}">${fmtGrowthBytes(h.growth_memory_bytes)}</td>`
          : '<td class="num muted">N/A</td>';
        const releasedCell = hasMem
          ? `<td class="num ${h.released_memory_bytes > 0 ? "mem-released" : "delta-neutral"}">${fmtReleasedBytes(h.released_memory_bytes)}</td>`
          : '<td class="num muted">N/A</td>';
        const hl = state.highlightedHotspotSymbolIds.has(h.symbol_id) ? " row-highlight" : "";
        return `
          <tr class="clickable-row${hl}" data-hotspot-name="${esc(h.name)}" data-hotspot-file="${esc(h.filename || "")}" data-hotspot-sym-id="${h.symbol_id}" title="Click to highlight on Timeline">
            <td class="sticky-symbol" title="${esc(h.name + (h.filename ? " (" + h.filename + ":" + h.line + ")" : ""))}">${esc(h.name)}${inc}${loc}</td>
            <td class="num">${h.call_count}</td>
            <td class="num">${h.recursive_calls}</td>
            <td class="num">${fmtMs(h.wall_ns)}</td>
            <td class="num">${fmtMs(h.active_ns)}</td>
            <td class="num">${fmtMs(h.suspended_ns)}</td>
            <td class="num">${fmtMs(h.unobserved_ns)}</td>
            <td class="num"><strong>${fmtMs(h.observed_self_ns)}</strong></td>
            <td class="num">${pct}%</td>
            ${netCell}
            ${selfCell}
            ${growthCell}
            ${releasedCell}
          </tr>`;
      })
      .join("");
  }

  // ---- Virtualized Call Tree Tab ----

  function rebuildVisibleTreeRows() {
    const d = state.detail;
    state.visibleTreeRows = [];
    if (!d || !d.root_nodes || d.root_nodes.length === 0) {
      els.treeInfo.textContent = "0 nodes";
      return;
    }

    const stack = [];
    for (let i = d.root_nodes.length - 1; i >= 0; i--) {
      stack.push({ id: d.root_nodes[i], depth: 0 });
    }

    while (stack.length > 0) {
      const { id, depth } = stack.pop();
      const node = state.nodesById.get(id);
      if (!node) continue;
      state.visibleTreeRows.push({ node, depth });
      if (state.expandedNodes.has(id) && node.children && node.children.length > 0) {
        for (let i = node.children.length - 1; i >= 0; i--) {
          stack.push({ id: node.children[i], depth: depth + 1 });
        }
      }
    }

    els.treeInfo.textContent =
      `Showing ${state.visibleTreeRows.length.toLocaleString()} / ${d.nodes.length.toLocaleString()} nodes · click a row to inspect on Timeline`;
  }

  function renderTreeViewport() {
    const d = state.detail;
    if (!d || state.visibleTreeRows.length === 0) {
      els.treeSpacer.style.height = "0px";
      els.treeRows.innerHTML = '<div class="empty-state">No call tree nodes.</div>';
      return;
    }

    const totalRows = state.visibleTreeRows.length;
    els.treeSpacer.style.height = `${totalRows * TREE_ROW_HEIGHT}px`;

    const viewTop = els.treeViewport.scrollTop;
    const viewHeight = els.treeViewport.clientHeight || 480;
    const startIdx = Math.max(0, Math.floor(viewTop / TREE_ROW_HEIGHT) - TREE_OVERSCAN);
    const endIdx = Math.min(totalRows, Math.ceil((viewTop + viewHeight) / TREE_ROW_HEIGHT) + TREE_OVERSCAN);

    const html = [];
    for (let i = startIdx; i < endIdx; i++) {
      const { node, depth } = state.visibleTreeRows[i];
      const sym = d.symbols[String(node.symbol_id)] || { name: "<unknown>", filename: "", line: 0 };
      const hasChildren = node.children && node.children.length > 0;
      const isExpanded = state.expandedNodes.has(node.id);
      const toggleChar = hasChildren ? (isExpanded ? "▾" : "▸") : "·";
      const badges = [];
      if (node.fiber_id > 0) badges.push(`<span class="badge badge-muted">fiber=${node.fiber_id}</span>`);
      if ((node.flags & 1) !== 0) badges.push('<span class="badge badge-muted">internal</span>');
      if ((node.flags & 2) !== 0) badges.push('<span class="badge badge-err">unwound</span>');
      if (node.unclosed) badges.push('<span class="badge badge-warn">unclosed</span>');

      const hasMem = Boolean(d.analysis && d.analysis.has_memory);
      const memSuffix = hasMem
        ? ` net_mem=${fmtSignedBytes(node.net_memory_bytes)} self_mem=${fmtSignedBytes(node.self_memory_bytes)}`
        : "";
      const metrics =
        (node.suspended_ns > 0
          ? `wall=${fmtMs(node.wall_ns)}ms active=${fmtMs(node.active_ns)}ms susp=${fmtMs(node.suspended_ns)}ms self=${fmtMs(node.observed_self_ns)}ms`
          : `wall=${fmtMs(node.wall_ns)}ms self=${fmtMs(node.observed_self_ns)}ms`) + memSuffix;

      const childHint = hasChildren && !isExpanded ? ` <span class="muted">(${node.children.length})</span>` : "";
      const padLeft = 10 + depth * 20;
      const hl = state.highlightedTreeNodeId === node.id ? " tree-row-highlight" : "";

      html.push(
        `<div class="tree-row${hl}" data-tree-node-id="${node.id}" style="top:${i * TREE_ROW_HEIGHT}px;padding-left:${padLeft}px">` +
          `<span class="tree-toggle" data-toggle-id="${node.id}">${toggleChar}</span>` +
          `<span>${esc(sym.name)}${childHint}</span>` +
          `<span class="tree-metrics">${metrics}</span>` +
          `${badges.join(" ")}` +
          `</div>`
      );
    }

    els.treeRows.innerHTML = html.join("");
  }

  function revealNodeInCallTree(nodeId) {
    if (!state.detail || !state.nodesById.has(nodeId)) return;
    let cur = state.parentById.get(nodeId);
    while (cur !== undefined) {
      state.expandedNodes.add(cur);
      cur = state.parentById.get(cur);
    }
    state.highlightedTreeNodeId = nodeId;
    state.dirtyTabs.tree = true;
    activateTab("tree");

    const rowIdx = state.visibleTreeRows.findIndex((r) => r.node.id === nodeId);
    if (rowIdx !== -1) {
      const targetTop = Math.max(0, rowIdx * TREE_ROW_HEIGHT - (els.treeViewport.clientHeight || 400) / 3);
      els.treeViewport.scrollTop = targetTop;
      renderTreeViewport();
    }
  }

  // ---- Compare Tab (GET /api/compare?base=A&target=B) ----

  function fmtSignedDur(ns) {
    if (ns === 0) return "±0";
    const sign = ns > 0 ? "+" : "-";
    return `${sign}${fmtDur(Math.abs(ns))}`;
  }

  function fmtSignedInt(n) {
    if (n === 0) return "0";
    return n > 0 ? `+${n}` : String(n);
  }

  function deltaClass(v) {
    if (v < 0) return "delta-better";
    if (v > 0) return "delta-worse";
    return "delta-neutral";
  }

  function diffStatusBadge(status) {
    if (status === "improved") return '<span class="badge badge-ok">improved</span>';
    if (status === "regressed") return '<span class="badge badge-err">regressed</span>';
    if (status === "added") return '<span class="badge badge-warn">added</span>';
    if (status === "removed") return '<span class="badge badge-accent">removed</span>';
    if (status === "incomplete") return '<span class="badge badge-warn">incomplete</span>';
    return '<span class="badge badge-muted">unchanged</span>';
  }

  function buildBaselineOptionsHtml(excludeId, selectedId) {
    const others = state.traces.filter((t) => t.id !== excludeId);
    const opts = ['<option value="">Select baseline request...</option>'];
    let hasSelected = false;
    for (const t of others) {
      if (t.id === selectedId) hasSelected = true;
      const sel = t.id === selectedId ? " selected" : "";
      const label = `#${t.id} ${t.method} ${t.uri} (${fmtDur(t.duration_ns)})`;
      opts.push(`<option value="${t.id}"${sel}>${esc(label)}</option>`);
    }
    if (selectedId && !hasSelected && state.baseline && state.baseline.id === selectedId) {
      const b = state.baseline;
      const label = `#${b.id} ${b.method} ${b.uri} (${fmtDur(b.duration_ns)}) [filtered]`;
      opts.splice(1, 0, `<option value="${b.id}" selected>${esc(label)}</option>`);
    }
    return opts.join("");
  }

  async function loadAndRenderCompare() {
    if (state.compareAbort) {
      state.compareAbort.abort();
      state.compareAbort = null;
    }
    const d = state.detail;
    if (!d || !state.baseline || state.baseline.id === d.summary.id) {
      state.compareData = null;
      state.compareLoading = false;
      state.compareError = "";
      renderCompare();
      return;
    }

    const baseId = state.baseline.id;
    const targetId = d.summary.id;
    const controller = new AbortController();
    state.compareAbort = controller;
    const seq = ++state.compareSeq;

    state.compareLoading = true;
    state.compareError = "";
    renderCompare();

    try {
      const resp = await fetch(`/api/compare?base=${baseId}&target=${targetId}`, {
        signal: controller.signal,
      });
      if (seq !== state.compareSeq) return;
      if (!resp.ok) {
        state.compareLoading = false;
        state.compareData = null;
        state.compareError = `Compare request failed (HTTP ${resp.status}).`;
        renderCompare();
        return;
      }
      const data = await resp.json();
      if (seq !== state.compareSeq) return;
      state.compareLoading = false;
      state.compareData = data;
      if (state.baseline && state.baseline.id === baseId && data.meta) {
        const prevSummaryLoaded = state.baseline.summary_loaded !== false;
        const prevUri = state.baseline.uri;
        const prevDur = state.baseline.duration_ns;
        const prevTot = state.baseline.total_net_memory_bytes;
        const prevHas = state.baseline.has_total_net_memory;
        const prevErrCap = state.baseline.has_error_capture;
        const prevErrTrunc = state.baseline.errors_truncated;
        const prevErrLoaded = state.baseline.err_loaded;
        const prevRedisCap = state.baseline.has_redis_capture;
        const prevRedisTrunc = state.baseline.redis_truncated;
        const prevRedisLoaded = state.baseline.redis_loaded;
        if (data.base) {
          state.baseline = makeBaselineFromSummary(data.base);
        }
        state.baseline.summary_loaded = true;
        state.baseline.has_memory = Boolean(data.meta.base_has_memory);
        state.baseline.has_total_net_memory = Boolean(data.meta.base_has_total_net_memory);
        state.baseline.total_net_memory_bytes = data.meta.base_has_total_net_memory
          ? data.meta.base_net_memory_bytes
          : null;
        state.baseline.has_error_capture = data.meta.base_has_error_capture !== false;
        state.baseline.errors_truncated = Boolean(data.meta.base_errors_truncated);
        state.baseline.err_loaded = true;
        state.baseline.has_redis_capture = data.meta.base_has_redis_capture !== false;
        state.baseline.redis_truncated = Boolean(data.meta.base_redis_truncated);
        state.baseline.redis_loaded = true;
        state.baseline.mem_loaded = true;
        cancelBaselineHydration();
        if (
          !prevSummaryLoaded ||
          prevUri !== state.baseline.uri ||
          prevDur !== state.baseline.duration_ns ||
          prevHas !== state.baseline.has_total_net_memory ||
          prevTot !== state.baseline.total_net_memory_bytes ||
          prevErrCap !== state.baseline.has_error_capture ||
          prevErrTrunc !== state.baseline.errors_truncated ||
          prevErrLoaded !== state.baseline.err_loaded ||
          prevRedisCap !== state.baseline.has_redis_capture ||
          prevRedisTrunc !== state.baseline.redis_truncated ||
          prevRedisLoaded !== state.baseline.redis_loaded
        ) {
          renderTraceList();
          renderDetail();
        }
      }
      renderCompare();
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq === state.compareSeq) {
        state.compareLoading = false;
        state.compareData = null;
        state.compareError = "Failed to load comparison.";
        renderCompare();
      }
    }
  }

  function renderCompare() {
    const root = els.compareRoot;
    const d = state.detail;
    if (!d) {
      root.innerHTML = "";
      return;
    }

    if (!state.baseline || state.baseline.id === d.summary.id) {
      const msg =
        state.baseline && state.baseline.id === d.summary.id
          ? `Trace #${d.summary.id} is currently pinned as Baseline. Select another request in the sidebar or pick a different baseline below.`
          : `Pin a baseline request first, or pick one below to diff against #${d.summary.id}.`;
      root.innerHTML = `
        <div class="compare-empty">
          <div>${esc(msg)}</div>
          <div class="compare-controls">
            <select class="select-sm" data-compare-pick-base>
              ${buildBaselineOptionsHtml(d.summary.id, null)}
            </select>
          </div>
        </div>`;
      return;
    }

    if (state.compareLoading) {
      root.innerHTML = `<div class="compare-empty">Comparing Baseline #${state.baseline.id} &rarr; #${d.summary.id}...</div>`;
      return;
    }

    if (state.compareError || !state.compareData) {
      root.innerHTML = `
        <div class="compare-empty">
          <div>${esc(state.compareError || "No comparison data.")}</div>
          <div class="compare-controls">
            <button class="btn btn-sm btn-primary" data-cmp-retry>Retry</button>
            <select class="select-sm" data-compare-pick-base title="Change baseline trace">
              ${buildBaselineOptionsHtml(d.summary.id, state.baseline.id)}
            </select>
          </div>
        </div>`;
      return;
    }

    const cmp = state.compareData;
    const meta = cmp.meta || {};
    const del = cmp.deltas;
    const cnt = cmp.counts;

    const warnings = [];
    if (meta.base_incomplete || meta.target_incomplete) {
      const sides = [];
      if (meta.base_incomplete) {
        sides.push(meta.base_queries_truncated ? `Base #${cmp.base.id} (SQL truncated)` : `Base #${cmp.base.id}`);
      }
      if (meta.target_incomplete) {
        sides.push(
          meta.target_queries_truncated ? `Target #${cmp.target.id} (SQL truncated)` : `Target #${cmp.target.id}`
        );
      }
      warnings.push(
        `Incomplete trace detected (${sides.join(", ")}). Rows affected by missing data are marked incomplete instead of added/removed/improved.`
      );
    }
    if (meta.base_http_truncated || meta.target_http_truncated) {
      warnings.push(
        "One or both traces hit the outbound HTTP limit (4096 requests); HTTP diffs are marked incomplete."
      );
    }
    if (meta.base_redis_truncated || meta.target_redis_truncated) {
      warnings.push(
        "One or both traces hit the Redis command limit (4096 commands); Redis diffs are marked incomplete."
      );
    }
    if (meta.mode_mismatch) {
      warnings.push(
        `Mode mismatch (${meta.base_mode || cmp.base.mode} -> ${meta.target_mode || cmp.target.mode}): internal and /vendor/ call visibility differs between traces.`
      );
    }
    if (meta.memory_comparable && !meta.total_net_memory_comparable) {
      const miss = [];
      if (!meta.base_has_total_net_memory) miss.push(`Base #${cmp.base.id}`);
      if (!meta.target_has_total_net_memory) miss.push(`Target #${cmp.target.id}`);
      warnings.push(
        `Request-level Net Memory Delta is partial (N/A) because ${miss.join(" and ")} missed RequestEnd due to truncation; per-function observed memory deltas remain available.`
      );
    } else if (Boolean(meta.base_has_memory) !== Boolean(meta.target_has_memory)) {
      warnings.push(
        `Memory capture enabled on only one side (Base=${meta.base_has_memory ? "on" : "off"}, Target=${meta.target_has_memory ? "on" : "off"}); memory deltas show N/A.`
      );
    }
    const warningHtml = warnings
      .map((w) => `<div class="notice">${esc(w)}</div>`)
      .join("");

    const sqlSection =
      cmp.queries.length > 0
        ? `
          <div class="compare-section-head">
            <h3>SQL Fingerprint Diff (${cmp.queries.length})</h3>
            <div class="muted">
              ${cnt.fixed_n_plus_one > 0 ? `<span class="badge badge-ok">${cnt.fixed_n_plus_one} N+1 fixed</span> ` : ""}
              ${cnt.new_n_plus_one > 0 ? `<span class="badge badge-err">${cnt.new_n_plus_one} new N+1</span> ` : ""}
              ${del.query_errors > 0 ? `<span class="badge badge-err">+${del.query_errors} SQL err</span>` : del.query_errors < 0 ? `<span class="badge badge-ok">${del.query_errors} SQL err</span>` : ""}
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th class="num">Base ×</th>
                  <th class="num">Target ×</th>
                  <th class="num">Δ Count</th>
                  <th class="num">Base Time</th>
                  <th class="num">Target Time</th>
                  <th class="num">Δ Time</th>
                  <th>Origin</th>
                  <th>SQL Fingerprint</th>
                </tr>
              </thead>
              <tbody>
                ${cmp.queries
                  .map((q) => {
                    const isInc = q.status === "incomplete";
                    const n1Tag = q.n_plus_one_fixed
                      ? ' <span class="badge badge-ok">N+1 FIXED</span>'
                      : q.n_plus_one_new
                        ? ' <span class="badge badge-err">NEW N+1</span>'
                        : q.target_n_plus_one && !isInc
                          ? ' <span class="badge badge-err">N+1</span>'
                          : "";
                    const errTag =
                      q.delta_errors !== 0 && isInc
                        ? ` <span class="badge badge-warn">err ${q.base_errors}&rarr;${q.target_errors}</span>`
                        : q.delta_errors > 0
                          ? ` <span class="badge badge-err">+${q.delta_errors} err (${q.base_errors}&rarr;${q.target_errors})</span>`
                          : q.delta_errors < 0
                            ? ` <span class="badge badge-ok">${q.delta_errors} err (${q.base_errors}&rarr;${q.target_errors})</span>`
                            : q.target_errors > 0
                              ? ` <span class="badge badge-err">${q.target_errors} err</span>`
                              : "";
                    const origin = q.origin_file
                      ? `${q.origin_file}:${q.origin_line}` +
                        (q.origin_func ? ` (${q.origin_func})` : "")
                      : "-";
                    return `
                      <tr>
                        <td>${diffStatusBadge(q.status)} ${renderSqlDriverBadge(q.driver)}${errTag}${n1Tag}</td>
                        <td class="num">${q.base_count}</td>
                        <td class="num">${q.target_count}</td>
                        <td class="num ${deltaClass(q.delta_count)}">${fmtSignedInt(q.delta_count)}</td>
                        <td class="num">${fmtDur(q.base_total_ns)}</td>
                        <td class="num">${fmtDur(q.target_total_ns)}</td>
                        <td class="num ${deltaClass(q.delta_total_ns)}">${fmtSignedDur(q.delta_total_ns)}</td>
                        <td title="${esc(q.origin_func || "")}">${esc(origin)}</td>
                        <td class="sql-cell" title="${esc(q.fingerprint)}">${esc(q.fingerprint)}</td>
                      </tr>`;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
        : "";

    const cmpHttp = cmp.http_requests || [];
    const httpSection =
      cmpHttp.length > 0
        ? `
          <div class="compare-section-head">
            <h3>HTTP Outbound Diff (${cmpHttp.length})</h3>
            <div class="muted">
              ${(cnt.fixed_repeated_http || 0) > 0 ? `<span class="badge badge-ok">${cnt.fixed_repeated_http} repeated fixed</span> ` : ""}
              ${(cnt.new_repeated_http || 0) > 0 ? `<span class="badge badge-err">${cnt.new_repeated_http} new repeated</span> ` : ""}
              ${(del.http_errors || 0) > 0 ? `<span class="badge badge-err">+${del.http_errors} HTTP err</span>` : (del.http_errors || 0) < 0 ? `<span class="badge badge-ok">${del.http_errors} HTTP err</span>` : ""}
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th class="num">Base ×</th>
                  <th class="num">Target ×</th>
                  <th class="num">Δ Count</th>
                  <th class="num">Base Time</th>
                  <th class="num">Target Time</th>
                  <th class="num">Δ Time</th>
                  <th>Origin</th>
                  <th>Endpoint</th>
                </tr>
              </thead>
              <tbody>
                ${cmpHttp
                  .map((h) => {
                    const isInc = h.status === "incomplete";
                    const repTag = h.repeated_fixed
                      ? ' <span class="badge badge-ok">REPEATED FIXED</span>'
                      : h.repeated_new
                        ? ' <span class="badge badge-err">NEW REPEATED</span>'
                        : h.target_repeated && !isInc
                          ? ' <span class="badge badge-warn">REPEATED</span>'
                          : "";
                    const errTag =
                      h.delta_errors !== 0 && isInc
                        ? ` <span class="badge badge-warn">err ${h.base_errors}&rarr;${h.target_errors}</span>`
                        : h.delta_errors > 0
                          ? ` <span class="badge badge-err">+${h.delta_errors} err (${h.base_errors}&rarr;${h.target_errors})</span>`
                          : h.delta_errors < 0
                            ? ` <span class="badge badge-ok">${h.delta_errors} err (${h.base_errors}&rarr;${h.target_errors})</span>`
                            : h.target_errors > 0
                              ? ` <span class="badge badge-err">${h.target_errors} err</span>`
                              : "";
                    const origin = h.origin_file
                      ? `${h.origin_file}:${h.origin_line}` +
                        (h.origin_func ? ` (${h.origin_func})` : "")
                      : "-";
                    const ep = `${h.method} ${h.host}${h.endpoint}`;
                    return `
                      <tr>
                        <td>${diffStatusBadge(h.status)}${errTag}${repTag}</td>
                        <td class="num">${h.base_count}</td>
                        <td class="num">${h.target_count}</td>
                        <td class="num ${deltaClass(h.delta_count)}">${fmtSignedInt(h.delta_count)}</td>
                        <td class="num">${fmtDur(h.base_total_ns)}</td>
                        <td class="num">${fmtDur(h.target_total_ns)}</td>
                        <td class="num ${deltaClass(h.delta_total_ns)}">${fmtSignedDur(h.delta_total_ns)}</td>
                        <td title="${esc(h.origin_func || "")}">${esc(origin)}</td>
                        <td class="net-target-cell" title="${esc(ep)}">${esc(ep)}</td>
                      </tr>`;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
        : "";

    if (state.compareFnFilter === "incomplete" && (cnt.incomplete_functions || 0) === 0) {
      state.compareFnFilter = "all";
    }
    const fnSearch = state.compareFnSearch.trim().toLowerCase();
    let fnRows = cmp.functions.filter((f) => {
      if (state.compareFnFilter !== "all" && f.status !== state.compareFnFilter) return false;
      if (fnSearch) {
        const hay = `${f.name} ${f.filename}`.toLowerCase();
        if (!hay.includes(fnSearch)) return false;
      }
      return true;
    });

    fnRows.sort((a, b) => {
      const k = state.compareSortKey;
      const av = k.startsWith("delta_") ? Math.abs(a[k] || 0) : a[k] || 0;
      const bv = k.startsWith("delta_") ? Math.abs(b[k] || 0) : b[k] || 0;
      return state.compareSortDesc ? bv - av : av - bv;
    });

    const sortHdr = (key, label) => {
      const cls = state.compareSortKey === key ? "num sorted" : "num";
      return `<th class="${cls}" data-cmp-sort="${key}" style="cursor:pointer">${label}</th>`;
    };

    const chipDefs = [
      ["all", `All (${cmp.functions.length})`],
      ["regressed", `Regressed (${cnt.regressed_functions})`],
      ["improved", `Improved (${cnt.improved_functions})`],
      ["added", `Added (${cnt.added_functions})`],
      ["removed", `Removed (${cnt.removed_functions})`],
    ];
    if ((cnt.incomplete_functions || 0) > 0) {
      chipDefs.push(["incomplete", `Incomplete (${cnt.incomplete_functions})`]);
    }
    const fnChips = chipDefs
      .map(
        ([k, lbl]) =>
          `<button class="chip${state.compareFnFilter === k ? " active" : ""}" data-cmp-filter="${k}">${lbl}</button>`
      )
      .join("");

    const ins = cmp.insights || null;
    const insItems = (ins && ins.items) || [];
    const insCounts = {
      all: insItems.length,
      new: ins ? ins.new_count || 0 : 0,
      regressed: ins ? ins.regressed_count || 0 : 0,
      fixed: ins ? ins.fixed_count || 0 : 0,
      improved: ins ? ins.improved_count || 0 : 0,
      incomplete: ins ? ins.incomplete_count || 0 : 0,
      unchanged: ins ? ins.unchanged_count || 0 : 0,
    };
    if (state.compareInsightFilter !== "all" && (insCounts[state.compareInsightFilter] || 0) === 0) {
      state.compareInsightFilter = "all";
    }

    const insStatusBadge = (st) => {
      if (st === "fixed") return '<span class="badge badge-ok">FIXED</span>';
      if (st === "improved") return '<span class="badge badge-ok">IMPROVED</span>';
      if (st === "new") return '<span class="badge badge-err">NEW</span>';
      if (st === "regressed") return '<span class="badge badge-err">REGRESSED</span>';
      if (st === "incomplete") return '<span class="badge badge-warn">INCOMPLETE</span>';
      return '<span class="badge badge-muted">UNCHANGED</span>';
    };

    const insVisible = [];
    for (let i = 0; i < insItems.length; i++) {
      if (state.compareInsightFilter !== "all" && insItems[i].status !== state.compareInsightFilter) continue;
      insVisible.push({ item: insItems[i], origIdx: i });
    }

    const insChipDefs = [
      ["all", `All (${insCounts.all})`],
      ["new", `New (${insCounts.new})`],
      ["regressed", `Regressed (${insCounts.regressed})`],
      ["fixed", `Fixed (${insCounts.fixed})`],
      ["improved", `Improved (${insCounts.improved})`],
      ["incomplete", `Incomplete (${insCounts.incomplete})`],
      ["unchanged", `Unchanged (${insCounts.unchanged})`],
    ].filter(([k]) => k === "all" || insCounts[k] > 0);

    const insChipsHtml = insChipDefs
      .map(
        ([k, lbl]) =>
          `<button class="chip${state.compareInsightFilter === k ? " active" : ""}" data-cmp-ins-filter="${k}">${lbl}</button>`
      )
      .join("");

    const cmpErrs = cmp.errors || [];
    const errorsComparable =
      meta.errors_comparable !== undefined
        ? Boolean(meta.errors_comparable)
        : cmp.errors_comparable !== undefined
          ? Boolean(cmp.errors_comparable)
          : !meta.base_errors_truncated && !meta.target_errors_truncated;

    const errSection =
      cmpErrs.length > 0
        ? `
          <div class="compare-section-head">
            <h3>Exceptions &amp; PHP Error Diff (${cmpErrs.length})</h3>
            <span class="muted">${
              errorsComparable
                ? `fixed=${cnt.fixed_errors || 0} · new=${cnt.new_errors || 0}`
                : `incomplete=${cnt.incomplete_errors || cmpErrs.length} (${
                    meta.base_has_error_capture === false || meta.target_has_error_capture === false
                      ? "pre-v5 trace"
                      : "error capture truncated"
                  })`
            }</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Type</th>
                  <th class="num">Base</th>
                  <th class="num">Target</th>
                  <th class="num">Δ Count</th>
                  <th>Origin</th>
                </tr>
              </thead>
              <tbody>
                ${cmpErrs
                  .map((e) => {
                    const origin = e.origin_file
                      ? `${e.origin_file}:${e.origin_line}` +
                        (e.origin_func ? ` (${e.origin_func})` : "")
                      : "-";
                    const isInc = !errorsComparable || e.status === "incomplete";
                    const uncTag = isInc
                      ? ""
                      : e.target_uncaught > 0
                        ? ` <span class="badge badge-err">${e.target_uncaught} uncaught</span>`
                        : e.base_uncaught > 0 && e.target_uncaught === 0
                          ? ' <span class="badge badge-ok">UNCAUGHT FIXED</span>'
                          : "";
                    const baseCell =
                      meta.base_has_error_capture === false ? '<span class="muted">N/A</span>' : String(e.base_count);
                    const targetCell =
                      meta.target_has_error_capture === false ? '<span class="muted">N/A</span>' : String(e.target_count);
                    const deltaCell = isInc
                      ? '<td class="num muted">N/A</td>'
                      : `<td class="num ${deltaClass(e.delta_count)}">${fmtSignedInt(e.delta_count)}</td>`;
                    return `
                      <tr>
                        <td>${diffStatusBadge(e.status)}${uncTag}</td>
                        <td><span class="badge badge-muted">${esc(e.severity)}</span></td>
                        <td class="mono">${esc(e.type)}</td>
                        <td class="num">${baseCell}</td>
                        <td class="num">${targetCell}</td>
                        ${deltaCell}
                        <td>${esc(origin)}</td>
                      </tr>`;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
        : "";

    const cmpRedis = cmp.redis || [];
    const redisComparable =
      meta.redis_comparable !== undefined
        ? Boolean(meta.redis_comparable)
        : cmp.redis_comparable !== undefined
          ? Boolean(cmp.redis_comparable)
          : !meta.base_redis_truncated && !meta.target_redis_truncated;

    const redisSection =
      cmpRedis.length > 0
        ? `
          <div class="compare-section-head">
            <h3>Redis Command Diff (${cmpRedis.length})</h3>
            <span class="muted">${
              redisComparable
                ? `${(cnt.fixed_repeated_redis || 0) > 0 ? `<span class="badge badge-ok">${cnt.fixed_repeated_redis} repeated fixed</span> ` : ""}${(cnt.new_repeated_redis || 0) > 0 ? `<span class="badge badge-err">${cnt.new_repeated_redis} new repeated</span> ` : ""}fixed=${cnt.fixed_repeated_redis || 0} · new=${cnt.new_repeated_redis || 0}`
                : `incomplete=${cnt.incomplete_redis || cmpRedis.length} (${
                    meta.base_has_redis_capture === false || meta.target_has_redis_capture === false
                      ? "pre-v6 trace"
                      : "Redis capture truncated"
                  })`
            }</span>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Command</th>
                  <th>Key Pattern</th>
                  <th class="num">Base ×</th>
                  <th class="num">Target ×</th>
                  <th class="num">Δ Count</th>
                  <th class="num">Base Time</th>
                  <th class="num">Target Time</th>
                  <th class="num">Δ Time</th>
                  <th>Origin</th>
                </tr>
              </thead>
              <tbody>
                ${cmpRedis
                  .map((r) => {
                    const isInc = !redisComparable || r.status === "incomplete";
                    const repTag = isInc
                      ? ""
                      : r.repeated_fixed
                        ? ' <span class="badge badge-ok">REPEATED FIXED</span>'
                        : r.repeated_new
                          ? ' <span class="badge badge-err">NEW REPEATED</span>'
                          : r.target_repeated
                            ? ' <span class="badge badge-warn">REPEATED</span>'
                            : "";
                    const errTag =
                      r.delta_errors !== 0 && isInc
                        ? ` <span class="badge badge-warn">err ${r.base_errors}&rarr;${r.target_errors}</span>`
                        : r.delta_errors > 0
                          ? ` <span class="badge badge-err">+${r.delta_errors} err</span>`
                          : r.delta_errors < 0
                            ? ` <span class="badge badge-ok">${r.delta_errors} err</span>`
                            : r.target_errors > 0
                              ? ` <span class="badge badge-err">${r.target_errors} err</span>`
                              : "";
                    const origin = r.origin_file
                      ? `${r.origin_file}:${r.origin_line}` +
                        (r.origin_func ? ` (${r.origin_func})` : "")
                      : "-";
                    const baseCnt = meta.base_has_redis_capture === false ? '<span class="muted">N/A</span>' : String(r.base_count);
                    const targetCnt = meta.target_has_redis_capture === false ? '<span class="muted">N/A</span>' : String(r.target_count);
                    const baseTime = meta.base_has_redis_capture === false ? '<span class="muted">N/A</span>' : fmtDur(r.base_total_ns);
                    const targetTime = meta.target_has_redis_capture === false ? '<span class="muted">N/A</span>' : fmtDur(r.target_total_ns);
                    const dCntCell = isInc
                      ? '<td class="num muted">N/A</td>'
                      : `<td class="num ${deltaClass(r.delta_count)}">${fmtSignedInt(r.delta_count)}</td>`;
                    const dTimeCell = isInc
                      ? '<td class="num muted">N/A</td>'
                      : `<td class="num ${deltaClass(r.delta_total_ns)}">${fmtSignedDur(r.delta_total_ns)}</td>`;
                    return `
                      <tr>
                        <td>${diffStatusBadge(r.status)}${errTag}${repTag}</td>
                        <td class="mono"><strong>${esc(r.command)}</strong></td>
                        <td class="mono" title="${esc(r.key_pattern || "")}">${esc(r.key_pattern || "-")}</td>
                        <td class="num">${baseCnt}</td>
                        <td class="num">${targetCnt}</td>
                        ${dCntCell}
                        <td class="num">${baseTime}</td>
                        <td class="num">${targetTime}</td>
                        ${dTimeCell}
                        <td title="${esc(r.origin_func || "")}">${esc(origin)}</td>
                      </tr>`;
                  })
                  .join("")}
              </tbody>
            </table>
          </div>`
        : "";

    const canInspectCmpInsight = (item) => {
      if (!item.in_target) return false;
      const queries = (state.detail && state.detail.queries) || [];
      const httpReqs = (state.detail && state.detail.http_requests) || [];
      const redisCmds = (state.detail && state.detail.redis_commands) || [];
      const errors = (state.detail && state.detail.errors) || [];
      const symbols = (state.detail && state.detail.symbols) || {};
      const hasNodes = (item.target_related_nodes || []).some((id) => state.nodesById.has(id));
      const hasQueries = (item.target_related_queries || []).some((q) => q >= 0 && q < queries.length);
      const hasHttp = (item.target_related_http || []).some((h) => h >= 0 && h < httpReqs.length);
      const hasRedis = (item.target_related_redis || []).some((r) => r >= 0 && r < redisCmds.length);
      const hasErrors = (item.target_related_errors || []).some((e) => e >= 0 && e < errors.length);
      const hasSyms = (item.target_related_symbols || []).some((id) => Boolean(symbols[String(id)]));
      if (item.category === "errors") return hasErrors || errors.length > 0;
      if (item.category === "redis") return hasRedis || redisCmds.length > 0;
      if (item.category === "database") return hasQueries || queries.length > 0;
      if (item.category === "network") return hasHttp || httpReqs.length > 0;
      if (item.category === "memory") return detailHasMemory() || hasNodes || hasSyms;
      if (item.category === "php") return hasNodes || hasSyms;
      return hasNodes;
    };

    const cmpPrimaryLabel = (kind, isIncomplete) =>
      isIncomplete && kind === "none" ? "Partial data" : insightPrimaryLabel(kind);

    const insightsSection = ins
      ? `
        <div class="compare-section-head">
          <h3>Insights Diff (${insItems.length})</h3>
          <div class="compare-controls">
            <span class="muted">${esc(cmpPrimaryLabel(ins.base_primary_bottleneck, Boolean(meta.base_incomplete)))} &rarr; ${esc(cmpPrimaryLabel(ins.target_primary_bottleneck, Boolean(meta.target_incomplete)))}</span>
            ${insItems.length > 0 ? `<div class="quick-filters">${insChipsHtml}</div>` : ""}
          </div>
        </div>
        ${
          insItems.length === 0
            ? '<div class="insights-clean-card">No bottlenecks detected in either Base or Target trace.</div>'
            : `<div class="compare-insights-list">${insVisible
                .map(({ item, origIdx }) => {
                  const origin = item.origin_file
                    ? `${item.origin_file}${item.origin_line > 0 ? `:${item.origin_line}` : ""}${item.origin_func ? ` (${item.origin_func})` : ""}`
                    : item.origin_func || "";
                  let impactStr;
                  if (item.status === "incomplete" && !item.in_target) {
                    impactStr = `${item.base_impact_score} &rarr; N/A`;
                  } else if (item.status === "incomplete" && !item.in_base) {
                    impactStr = `N/A &rarr; ${item.target_impact_score}`;
                  } else if (item.status === "incomplete") {
                    impactStr = `${item.base_impact_score} &rarr; ${item.target_impact_score} (partial)`;
                  } else {
                    impactStr = `${item.base_impact_score} &rarr; ${item.target_impact_score} (${fmtSignedInt(item.delta_impact_score)})`;
                  }
                  const impactCls =
                    item.status === "fixed" || item.status === "improved"
                      ? "delta-better"
                      : item.status === "new" || item.status === "regressed"
                        ? "delta-worse"
                        : "delta-neutral";
                  const inspectBtn = canInspectCmpInsight(item)
                    ? `<button class="btn btn-sm" data-cmp-ins-jump="${origIdx}">Inspect in Target</button>`
                    : "";
                  return `
                    <div class="compare-insight-row st-${esc(item.status)}">
                      <div class="compare-insight-head">
                        <div class="insight-title-row">
                          ${insStatusBadge(item.status)}
                          <span class="badge badge-muted">${esc(item.category)}</span>
                          <span class="insight-title">${esc(item.title)}</span>
                          <span class="insight-rule-id">${esc(item.rule_id)}</span>
                        </div>
                        <div class="compare-insight-right">
                          <span class="mono ${impactCls}" title="Impact score delta (Base -> Target)">impact ${impactStr}</span>
                          ${inspectBtn}
                        </div>
                      </div>
                      ${origin ? `<div class="insight-origin">${esc(origin)}</div>` : ""}
                      ${item.description ? `<div class="insight-desc">${esc(item.description)}</div>` : ""}
                    </div>`;
                })
                .join("")}</div>`
        }`
      : "";

    const insNetBad = ins ? (ins.new_count || 0) + (ins.regressed_count || 0) : 0;
    const insNetGood = ins ? (ins.fixed_count || 0) + (ins.improved_count || 0) : 0;
    const insKpiCls = insNetBad > 0 ? "delta-worse" : insNetGood > 0 ? "delta-better" : "delta-neutral";
    const insKpiVal = ins
      ? `${ins.fixed_count || 0} fixed · ${ins.new_count || 0} new`
      : "N/A";
    const insKpiSub = ins
      ? `reg=${ins.regressed_count || 0} · imp=${ins.improved_count || 0}${ins.incomplete_count > 0 ? ` · inc=${ins.incomplete_count}` : ""}`
      : "";

    root.innerHTML = `
      <div class="compare-banner">
        <div class="compare-endpoints">
          <span class="badge badge-accent">Base #${cmp.base.id}</span>
          <span class="badge badge-muted">${esc(meta.base_mode || cmp.base.mode)}</span>
          ${meta.base_incomplete ? '<span class="badge badge-warn">incomplete</span>' : ""}
          <span>${esc(cmp.base.method)} ${esc(cmp.base.uri)} (${fmtDur(cmp.base.duration_ns)})</span>
          <span class="muted">&rarr;</span>
          <span class="badge badge-ok">Target #${cmp.target.id}</span>
          <span class="badge badge-muted">${esc(meta.target_mode || cmp.target.mode)}</span>
          ${meta.target_incomplete ? '<span class="badge badge-warn">incomplete</span>' : ""}
          <span>${esc(cmp.target.method)} ${esc(cmp.target.uri)} (${fmtDur(cmp.target.duration_ns)})</span>
        </div>
        <div class="compare-controls">
          <select class="select-sm" data-compare-pick-base title="Change baseline trace">
            ${buildBaselineOptionsHtml(cmp.target.id, cmp.base.id)}
          </select>
          <button class="btn btn-sm" data-cmp-swap>Swap A &harr; B</button>
        </div>
      </div>

      ${warningHtml}

      <div class="compare-summary-grid">
        <div class="kpi">
          <div class="kpi-label">Duration Delta</div>
          <div class="kpi-value ${deltaClass(del.duration_ns)}">${fmtSignedDur(del.duration_ns)}</div>
          <div class="kpi-delta neutral">${fmtDur(cmp.base.duration_ns)} &rarr; ${fmtDur(cmp.target.duration_ns)}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Peak Memory Delta</div>
          <div class="kpi-value ${deltaClass(del.peak_memory_bytes)}">${del.peak_memory_bytes === 0 ? "±0" : (del.peak_memory_bytes > 0 ? "+" : "-") + fmtMem(Math.abs(del.peak_memory_bytes))}</div>
          <div class="kpi-delta neutral">${fmtMem(cmp.base.peak_memory_bytes)} &rarr; ${fmtMem(cmp.target.peak_memory_bytes)}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Net Memory Delta</div>
          ${
            meta.total_net_memory_comparable && del.net_memory_bytes !== null
              ? `<div class="kpi-value ${deltaClass(del.net_memory_bytes)}">${fmtSignedBytes(del.net_memory_bytes)}</div>` +
                `<div class="kpi-delta neutral">${fmtSignedBytes(meta.base_net_memory_bytes)} &rarr; ${fmtSignedBytes(meta.target_net_memory_bytes)}</div>`
              : meta.memory_comparable
                ? '<div class="kpi-value"><span class="badge badge-warn">partial (N/A)</span></div>' +
                  '<div class="kpi-delta neutral">RequestEnd truncated · per-function deltas below</div>'
                : '<div class="kpi-value muted">N/A</div>' +
                  `<div class="kpi-delta neutral">${
                    !meta.base_has_memory && !meta.target_has_memory
                      ? "memory capture disabled"
                      : !meta.base_has_memory
                        ? "base has no memory data"
                        : "target has no memory data"
                  }</div>`
          }
        </div>
        <div class="kpi">
          <div class="kpi-label">Calls Delta</div>
          <div class="kpi-value ${deltaClass(del.total_calls)}">${fmtSignedInt(del.total_calls)}</div>
          <div class="kpi-delta neutral">${cmp.base.total_calls} &rarr; ${cmp.target.total_calls}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">SQL Queries Delta</div>
          <div class="kpi-value ${deltaClass(del.total_queries)}">${fmtSignedInt(del.total_queries)} (${fmtSignedDur(del.total_query_ns)})</div>
          <div class="kpi-delta neutral">${cmp.base.query_count} &rarr; ${cmp.target.query_count} queries</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">N+1 Diff</div>
          <div class="kpi-value ${deltaClass(del.n_plus_one_groups)}">${fmtSignedInt(del.n_plus_one_groups)}</div>
          <div class="kpi-delta neutral">fixed=${cnt.fixed_n_plus_one} · new=${cnt.new_n_plus_one}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">HTTP Outbound Delta</div>
          <div class="kpi-value ${deltaClass(del.http_wall_ns !== undefined ? del.http_wall_ns : del.total_http_ns || 0)}">${fmtSignedInt(del.total_http_requests || 0)} (${fmtSignedDur(del.http_wall_ns !== undefined ? del.http_wall_ns : del.total_http_ns || 0)} wall)</div>
          <div class="kpi-delta neutral">${cmp.base.http_count || 0} &rarr; ${cmp.target.http_count || 0} req · sum ${fmtSignedDur(del.total_http_ns || 0)} · err ${fmtSignedInt(del.http_errors || 0)}</div>
        </div>
        <div class="kpi">
          <div class="kpi-label">Redis Diff</div>
          ${
            redisComparable && del.total_redis !== null && del.total_redis !== undefined
              ? `<div class="kpi-value ${deltaClass(del.total_redis_ns || 0)}">${fmtSignedInt(del.total_redis)} (${fmtSignedDur(del.total_redis_ns || 0)})</div>
                 <div class="kpi-delta neutral">${cmp.base.redis_count || 0} &rarr; ${cmp.target.redis_count || 0} cmd · err ${fmtSignedInt(del.redis_errors || 0)}</div>`
              : `<div class="kpi-value muted">N/A</div>
                 <div class="kpi-delta neutral">${
                   meta.base_has_redis_capture === false || meta.target_has_redis_capture === false
                     ? "unavailable (pre-v6 trace)"
                     : "incomplete (Redis capture truncated)"
                 }</div>`
          }
        </div>
        <div class="kpi">
          <div class="kpi-label">Errors Diff</div>
          ${
            errorsComparable && del.total_errors !== null && del.total_errors !== undefined
              ? `<div class="kpi-value ${deltaClass(del.total_errors)}">${fmtSignedInt(del.total_errors)}</div>
                 <div class="kpi-delta neutral">${cmp.base.error_count || 0} &rarr; ${cmp.target.error_count || 0} · uncaught ${fmtSignedInt(del.uncaught_errors || 0)}</div>`
              : `<div class="kpi-value muted">N/A</div>
                 <div class="kpi-delta neutral">${
                   meta.base_has_error_capture === false || meta.target_has_error_capture === false
                     ? "unavailable (pre-v5 trace)"
                     : "incomplete (error capture truncated)"
                 }</div>`
          }
        </div>
        <div class="kpi">
          <div class="kpi-label">Insights Diff</div>
          <div class="kpi-value ${insKpiCls}">${insKpiVal}</div>
          <div class="kpi-delta neutral">${insKpiSub}</div>
        </div>
      </div>

      ${insightsSection}
      ${sqlSection}
      ${httpSection}
      ${redisSection}
      ${errSection}

      <div class="compare-section-head">
        <h3>Function Diff (${fnRows.length})</h3>
        <div class="compare-controls">
          <div class="quick-filters">${fnChips}</div>
          <input type="search" class="flame-search-input" data-cmp-search placeholder="Filter function..." value="${esc(state.compareFnSearch)}" autocomplete="off">
        </div>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Status</th>
              ${sortHdr("delta_calls", "Δ Calls")}
              ${sortHdr("base_self_ns", "Base Self")}
              ${sortHdr("target_self_ns", "Target Self")}
              ${sortHdr("delta_self_ns", "Δ Self")}
              ${sortHdr("delta_wall_ns", "Δ Wall")}
              ${sortHdr("delta_self_memory_bytes", "Δ Self Mem")}
              ${sortHdr("delta_net_memory_bytes", "Δ Net Mem")}
              <th>Symbol</th>
            </tr>
          </thead>
          <tbody>
            ${
              fnRows.length === 0
                ? '<tr><td colspan="9" class="muted">No functions match this filter.</td></tr>'
                : fnRows
                    .map((f) => {
                      const loc = f.filename ? `<span class="sym-file">${esc(f.filename)}:${f.line}</span>` : "";
                      const clickable =
                        f.target_calls > 0
                          ? ` class="clickable-row" data-cmp-fn="${esc(f.name)}" data-cmp-file="${esc(f.filename || "")}" title="Click to highlight in Target Timeline"`
                          : "";
                      const dSelfMemCell =
                        f.has_memory && f.delta_self_memory_bytes !== null
                          ? `<td class="num ${deltaClass(f.delta_self_memory_bytes)}" title="Base: ${fmtSignedBytes(f.base_self_memory_bytes)} -> Target: ${fmtSignedBytes(f.target_self_memory_bytes)}">${fmtSignedBytes(f.delta_self_memory_bytes)}</td>`
                          : '<td class="num muted">N/A</td>';
                      const dNetMemCell =
                        f.has_memory && f.delta_net_memory_bytes !== null
                          ? `<td class="num ${deltaClass(f.delta_net_memory_bytes)}" title="Base: ${fmtSignedBytes(f.base_net_memory_bytes)} -> Target: ${fmtSignedBytes(f.target_net_memory_bytes)}">${fmtSignedBytes(f.delta_net_memory_bytes)}</td>`
                          : '<td class="num muted">N/A</td>';
                      return `
                        <tr${clickable}>
                          <td>${diffStatusBadge(f.status)}</td>
                          <td class="num ${deltaClass(f.delta_calls)}">${fmtSignedInt(f.delta_calls)} <span class="muted">(${f.base_calls}&rarr;${f.target_calls})</span></td>
                          <td class="num">${fmtDur(f.base_self_ns)}</td>
                          <td class="num">${fmtDur(f.target_self_ns)}</td>
                          <td class="num ${deltaClass(f.delta_self_ns)}">${fmtSignedDur(f.delta_self_ns)}</td>
                          <td class="num ${deltaClass(f.delta_wall_ns)}">${fmtSignedDur(f.delta_wall_ns)}</td>
                          ${dSelfMemCell}
                          ${dNetMemCell}
                          <td>${esc(f.name)}${loc}</td>
                        </tr>`;
                    })
                    .join("")
            }
          </tbody>
        </table>
      </div>`;
  }

  // ---- Performance Trends Dashboard (CK22, GET /api/trends) ----

  function fmtTrendPctHtml(hasTrend, pct, titleExtra = "") {
    if (!hasTrend || pct === null || pct === undefined || !Number.isFinite(pct)) {
      return '<span class="trend-pill flat" title="Requires at least 4 requests to compare first half vs second half">N/A</span>';
    }
    const sign = pct > 0 ? "+" : "";
    const rounded = `${sign}${pct.toFixed(1)}%`;
    const cls = Math.abs(pct) < 3.0 ? "flat" : pct < 0 ? "faster" : "slower";
    const tip = titleExtra || "p50 change from first half to second half of window (negative = faster)";
    return `<span class="trend-pill ${cls}" title="${esc(tip)}">${rounded}</span>`;
  }

  function fmtBucketTime(epochSec, spanSec, bucketStepSec = 60) {
    if (!epochSec) return "";
    const d = new Date(epochSec * 1000);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    if (spanSec >= 86400 * 2) {
      const mo = String(d.getMonth() + 1).padStart(2, "0");
      const da = String(d.getDate()).padStart(2, "0");
      return `${mo}/${da} ${hh}:${mm}`;
    }
    if (bucketStepSec < 60) {
      return `${hh}:${mm}:${ss}`;
    }
    return `${hh}:${mm}`;
  }

  function currentTrendsFilterKey() {
    return `${state.trendsWindow}|${state.trendsEndpoint}`;
  }

  function currentTrendsScopeKey() {
    return `${state.trendsWindow}|${state.trendsEndpoint}|${state.trendsSort}`;
  }

  function openTrends() {
    state.trendsOpen = true;
    syncMainViewVisibility();
    loadTrends(false);
  }

  function closeTrends(reRenderTrace = true) {
    if (!state.trendsOpen) return;
    state.trendsOpen = false;
    state.trendsRefreshPending = false;
    if (state.trendsFetchTimer) {
      clearTimeout(state.trendsFetchTimer);
      state.trendsFetchTimer = null;
    }
    if (els.trendsChartTooltip) els.trendsChartTooltip.classList.add("hidden");
    syncMainViewVisibility();
    if (reRenderTrace && state.detail) {
      state.minimapCacheKey = "";
      state.dirtyTabs.flame = true;
      state.dirtyTabs.tree = true;
      renderActiveTab();
    }
  }

  function toggleTrends() {
    if (state.trendsOpen) {
      closeTrends(true);
    } else {
      openTrends();
    }
  }

  function scheduleTrendsFetch() {
    if (!state.trendsOpen || state.livePaused) return;
    const reqScope = currentTrendsScopeKey();
    if (state.trendsInFlight && state.trendsInFlightScope === reqScope) {
      // Do not abort an in-flight fetch for the same scope; coalesce into one follow-up fetch.
      state.trendsRefreshPending = true;
      return;
    }
    if (state.trendsFetchTimer) return;
    state.trendsFetchTimer = setTimeout(() => {
      state.trendsFetchTimer = null;
      if (!state.trendsOpen || state.livePaused) return;
      if (state.trendsInFlight && state.trendsInFlightScope === currentTrendsScopeKey()) {
        state.trendsRefreshPending = true;
        return;
      }
      loadTrends(true);
    }, 800);
  }

  async function loadTrends(silent = false) {
    if (silent && state.livePaused) return;
    const reqScope = currentTrendsScopeKey();
    const reqFilterKey = currentTrendsFilterKey();

    if (silent && state.trendsInFlight && state.trendsInFlightScope === reqScope) {
      state.trendsRefreshPending = true;
      return;
    }

    if (state.trendsFetchTimer) {
      clearTimeout(state.trendsFetchTimer);
      state.trendsFetchTimer = null;
    }
    state.trendsRefreshPending = false;

    if (state.trendsAbort) {
      state.trendsAbort.abort();
      state.trendsAbort = null;
    }
    const controller = new AbortController();
    state.trendsAbort = controller;
    const seq = ++state.trendsSeq;
    state.trendsInFlight = true;
    state.trendsInFlightSilent = Boolean(silent);
    state.trendsInFlightScope = reqScope;

    // Never show metrics/actions from a different window or endpoint while loading or on error.
    if (!state.trendsDataScope || state.trendsDataScope.filterKey !== reqFilterKey) {
      state.trendsData = null;
      state.trendsDataScope = null;
      state.trendsHoverBucket = -1;
      if (els.trendsChartTooltip) els.trendsChartTooltip.classList.add("hidden");
    }

    if (!silent) {
      state.trendsLoading = true;
      state.trendsError = "";
      renderTrends();
    }

    const qs = new URLSearchParams({
      window: state.trendsWindow,
      sort: state.trendsSort,
      limit: "50",
      buckets: "30",
    });
    if (state.trendsEndpoint) {
      qs.set("endpoint", state.trendsEndpoint);
    }

    try {
      const resp = await fetch(`/api/trends?${qs.toString()}`, { signal: controller.signal });
      if (seq !== state.trendsSeq) return;
      if (silent && state.livePaused) return;
      if (!resp.ok) {
        state.trendsLoading = false;
        state.trendsError = `Failed to load performance trends (HTTP ${resp.status}).`;
        renderTrends();
        return;
      }
      const data = await resp.json();
      if (seq !== state.trendsSeq) return;
      if (silent && state.livePaused) return;
      state.trendsLoading = false;
      state.trendsError = "";
      state.trendsData = data;
      state.trendsDataScope = { key: reqScope, filterKey: reqFilterKey };
      state.trendsHoverBucket = -1;
      renderTrends();
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq === state.trendsSeq && !(silent && state.livePaused)) {
        state.trendsLoading = false;
        state.trendsError = "Failed to load performance trends (network error).";
        renderTrends();
      }
    } finally {
      if (state.trendsAbort === controller) {
        state.trendsAbort = null;
        state.trendsInFlight = false;
        state.trendsInFlightSilent = false;
        state.trendsInFlightScope = null;
        if (state.trendsRefreshPending && state.trendsOpen && !state.livePaused && seq === state.trendsSeq) {
          state.trendsRefreshPending = false;
          loadTrends(true);
        }
      }
    }
  }

  function renderTrendsChart() {
    const canvas = els.trendsChart;
    const wrap = els.trendsChartWrap;
    if (!canvas || !wrap || !state.trendsOpen) return;

    const dpr = window.devicePixelRatio || 1;
    const width = Math.max(300, Math.floor(wrap.clientWidth || 640));
    const height = Math.max(180, Math.floor(wrap.clientHeight || 220));
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const data = state.trendsData;
    const buckets = (data && data.buckets) || [];
    const totalReqs = (data && data.overview && data.overview.total_requests) || 0;

    if (!data || buckets.length === 0 || totalReqs === 0) {
      state.trendsChartGeo = null;
      ctx.fillStyle = "#8d96ad";
      ctx.font = '13px "Nunito", system-ui, sans-serif';
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(
        state.trendsLoading ? "Loading trends..." : "No traces recorded in this time window.",
        width / 2,
        height / 2
      );
      return;
    }

    const padL = 62;
    const padR = 16;
    const padT = 14;
    const padB = 28;
    const plotW = Math.max(40, width - padL - padR);
    const plotH = Math.max(40, height - padT - padB);

    let maxLatNs = 1;
    let maxCount = 1;
    for (const b of buckets) {
      if (b.p95_ns > maxLatNs) maxLatNs = b.p95_ns;
      if (b.p50_ns > maxLatNs) maxLatNs = b.p50_ns;
      if (b.count > maxCount) maxCount = b.count;
    }
    maxLatNs = Math.max(1000, Math.ceil(maxLatNs * 1.12));

    const yForNs = (ns) => padT + plotH - clamp(ns / maxLatNs, 0, 1) * plotH;
    const stepW = plotW / buckets.length;
    const xCenter = (i) => padL + (i + 0.5) * stepW;

    state.trendsChartGeo = { padL, padR, padT, padB, plotW, plotH, stepW, buckets };

    // Gridlines + Y-axis labels
    ctx.strokeStyle = "rgba(51, 65, 85, 0.55)";
    ctx.lineWidth = 1;
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.fillStyle = "#8d96ad";
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const yTicks = [0, 0.25, 0.5, 0.75, 1];
    for (const f of yTicks) {
      const y = Math.round(padT + plotH * (1 - f)) + 0.5;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + plotW, y);
      ctx.stroke();
      ctx.fillText(fmtDur(maxLatNs * f), padL - 8, y);
    }

    // Hover bucket highlight column
    if (state.trendsHoverBucket >= 0 && state.trendsHoverBucket < buckets.length) {
      const hx = padL + state.trendsHoverBucket * stepW;
      ctx.fillStyle = "rgba(148, 163, 184, 0.09)";
      ctx.fillRect(hx, padT, stepW, plotH);
    }

    // Volume bars (bottom 36% of chart) + error overlay bars
    const volMaxH = plotH * 0.36;
    const barGap = stepW > 8 ? 2 : 0.5;
    const barW = Math.max(2, stepW - barGap * 2);
    for (let i = 0; i < buckets.length; i++) {
      const b = buckets[i];
      if (!b.count) continue;
      const bx = padL + i * stepW + barGap;
      const bh = Math.max(2, (b.count / maxCount) * volMaxH);
      ctx.fillStyle = "rgba(59, 130, 246, 0.26)";
      ctx.fillRect(bx, padT + plotH - bh, barW, bh);

      if (b.error_count > 0) {
        const eh = Math.max(3, (b.error_count / maxCount) * volMaxH);
        ctx.fillStyle = "rgba(239, 68, 68, 0.78)";
        ctx.fillRect(bx, padT + plotH - eh, barW, eh);
      }
    }

    // Draw latency polylines (connect non-empty buckets)
    const drawSeries = (getter, color, lineW) => {
      ctx.strokeStyle = color;
      ctx.lineWidth = lineW;
      ctx.beginPath();
      let started = false;
      for (let i = 0; i < buckets.length; i++) {
        if (!buckets[i].count) continue;
        const x = xCenter(i);
        const y = yForNs(getter(buckets[i]));
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.stroke();

      ctx.fillStyle = color;
      for (let i = 0; i < buckets.length; i++) {
        if (!buckets[i].count) continue;
        const x = xCenter(i);
        const y = yForNs(getter(buckets[i]));
        const r = i === state.trendsHoverBucket ? 4.2 : 2.4;
        ctx.beginPath();
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    drawSeries((b) => b.p95_ns, "#f59e0b", 1.8);
    drawSeries((b) => b.p50_ns, "#38bdf8", 2.1);

    // X-axis labels
    const spanSec = Math.max(
      1,
      (buckets[buckets.length - 1].bucket_end || 0) - (buckets[0].bucket_start || 0)
    );
    const stepSec = Math.max(1, (buckets[0].bucket_end || 0) - (buckets[0].bucket_start || 0));
    ctx.fillStyle = "#8d96ad";
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    const labelSlots = Math.min(6, buckets.length);
    for (let s = 0; s < labelSlots; s++) {
      const idx =
        labelSlots === 1
          ? 0
          : Math.round((s * (buckets.length - 1)) / (labelSlots - 1));
      const b = buckets[idx];
      ctx.fillText(fmtBucketTime(b.bucket_start, spanSec, stepSec), xCenter(idx), padT + plotH + 8);
    }
  }

  function renderTrends() {
    if (!els.trendsView) return;

    // Update window pills
    if (els.trendsWindowGroup) {
      els.trendsWindowGroup.querySelectorAll("[data-trends-window]").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.trendsWindow === state.trendsWindow);
      });
    }
    if (els.trendsScopeBadge) {
      els.trendsScopeBadge.textContent = state.trendsWindow === "all" ? "All time" : state.trendsWindow;
    }

    // Update active endpoint filter pill
    if (els.trendsEpPill && els.trendsEpPillText) {
      if (state.trendsEndpoint) {
        els.trendsEpPillText.textContent = state.trendsEndpoint;
        els.trendsEpPill.classList.remove("hidden");
      } else {
        els.trendsEpPill.classList.add("hidden");
      }
    }

    // Update endpoint sort headers
    els.trendsView.querySelectorAll("th[data-trends-sort]").forEach((th) => {
      th.classList.toggle("sorted", th.dataset.trendsSort === state.trendsSort);
    });

    // Update offender sub-tabs
    if (els.trendsOffenderTabs) {
      els.trendsOffenderTabs.querySelectorAll("[data-offender-tab]").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.offenderTab === state.trendsOffenderTab);
      });
    }
    if (els.trendsOffenderSql) {
      els.trendsOffenderSql.classList.toggle("hidden", state.trendsOffenderTab !== "sql");
      els.trendsOffenderHttp.classList.toggle("hidden", state.trendsOffenderTab !== "http");
      els.trendsOffenderRedis.classList.toggle("hidden", state.trendsOffenderTab !== "redis");
    }

    // Update trace mode toggle
    if (els.trendsTraceMode) {
      els.trendsTraceMode.querySelectorAll("[data-trends-traces]").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.trendsTraces === state.trendsTraceMode);
      });
    }

    const scopeMatches =
      state.trendsData &&
      state.trendsDataScope &&
      state.trendsDataScope.filterKey === currentTrendsFilterKey();
    const data = scopeMatches ? state.trendsData : null;

    if (state.trendsError) {
      els.trendsNotice.textContent =
        data ? `${state.trendsError} Showing previous snapshot.` : state.trendsError;
      els.trendsNotice.classList.remove("hidden");
    } else if (data && data.truncated) {
      els.trendsNotice.textContent = `Showing latest ${(data.scan_limit || 50000).toLocaleString()} traces in this window (scan cap reached).`;
      els.trendsNotice.classList.remove("hidden");
    } else {
      els.trendsNotice.classList.add("hidden");
    }

    if (!data) {
      if (els.trendsChartTooltip) els.trendsChartTooltip.classList.add("hidden");
      els.trendsSubtitle.textContent = state.trendsError
        ? state.trendsEndpoint
          ? `Unable to load trends for ${state.trendsEndpoint}.`
          : "Unable to load trends for the selected window."
        : state.trendsEndpoint
          ? `Loading trends for ${state.trendsEndpoint}...`
          : "Loading performance trends...";
      els.trendsEpCount.textContent = "0";
      els.trendsSqlBadge.textContent = "0";
      els.trendsHttpBadge.textContent = "0";
      els.trendsRedisBadge.textContent = "0";
      els.trendsKpiStrip.innerHTML =
        `<div class="kpi"><div class="kpi-label">Status</div><div class="kpi-value muted">${state.trendsLoading ? "Loading..." : state.trendsError ? "Unavailable" : "No data"}</div></div>`;
      els.trendsEndpointsBody.innerHTML =
        `<tr><td colspan="12" class="muted">${state.trendsLoading ? "Loading trends..." : state.trendsError ? "Failed to load trend data." : "No trend data available."}</td></tr>`;
      els.trendsSqlBody.innerHTML = '<tr><td colspan="11" class="muted">—</td></tr>';
      els.trendsHttpBody.innerHTML = '<tr><td colspan="11" class="muted">—</td></tr>';
      els.trendsRedisBody.innerHTML = '<tr><td colspan="12" class="muted">—</td></tr>';
      els.trendsTracesBody.innerHTML = '<tr><td colspan="10" class="muted">—</td></tr>';
      renderTrendsChart();
      return;
    }

    const ov = data.overview || {};
    const trendTip = ov.has_trend
      ? `First half p50: ${fmtDur(ov.prev_p50_ns)} -> Second half p50: ${fmtDur(ov.curr_p50_ns)}`
      : "Requires at least 4 requests in the window to compute p50 trend";
    els.trendsSubtitle.textContent = state.trendsEndpoint
      ? `Filtered to endpoint ${state.trendsEndpoint} · ${(ov.total_requests || 0).toLocaleString()} requests in window`
      : `${(ov.total_requests || 0).toLocaleString()} requests across ${(ov.unique_endpoints || 0).toLocaleString()} normalized endpoints`;

    const errPctStr = `${(ov.error_rate_pct || 0).toFixed(1)}%`;
    const errCls = (ov.error_requests || 0) > 0 ? "badge-err" : "badge-ok";
    const n1Cls = (ov.n_plus_one_requests || 0) > 0 ? "badge-err" : "badge-ok";
    els.trendsKpiStrip.innerHTML = [
      `<div class="kpi"><div class="kpi-label">Requests</div><div class="kpi-value">${(ov.total_requests || 0).toLocaleString()}</div><div class="kpi-delta neutral">${(ov.unique_endpoints || 0)} endpoints</div></div>`,
      `<div class="kpi"><div class="kpi-label">p50 / p95 / p99</div><div class="kpi-value">${ov.total_requests ? `${fmtDur(ov.p50_ns)} / ${fmtDur(ov.p95_ns)} / ${fmtDur(ov.p99_ns)}` : "—"}</div><div class="kpi-delta neutral">avg ${ov.total_requests ? fmtDur(ov.avg_ns) : "—"} · max ${ov.total_requests ? fmtDur(ov.max_ns) : "—"}</div></div>`,
      `<div class="kpi"><div class="kpi-label">p50 Trend</div><div class="kpi-value">${fmtTrendPctHtml(ov.has_trend, ov.trend_p50_pct, trendTip)}</div><div class="kpi-delta neutral">${ov.has_trend ? `${fmtDur(ov.prev_p50_ns)} &rarr; ${fmtDur(ov.curr_p50_ns)}` : "need 4+ reqs"}</div></div>`,
      `<div class="kpi"><div class="kpi-label">Error Rate</div><div class="kpi-value"><span class="badge ${errCls}">${errPctStr}</span></div><div class="kpi-delta neutral">${(ov.error_requests || 0)} errored reqs</div></div>`,
      `<div class="kpi"><div class="kpi-label">N+1 Requests</div><div class="kpi-value"><span class="badge ${n1Cls}">${ov.n_plus_one_requests || 0}</span></div><div class="kpi-delta neutral">${(ov.total_queries || 0).toLocaleString()} SQL · ${(ov.total_http || 0).toLocaleString()} HTTP · ${(ov.total_redis || 0).toLocaleString()} Redis</div></div>`,
      `<div class="kpi"><div class="kpi-label">Avg Peak Mem</div><div class="kpi-value">${ov.total_requests ? fmtMem(ov.avg_memory_bytes) : "—"}</div><div class="kpi-delta neutral">max ${ov.total_requests ? fmtMem(ov.max_memory_bytes) : "—"}</div></div>`,
    ].join("");

    // Endpoints table
    const eps = data.endpoints || [];
    els.trendsEpCount.textContent = String(eps.length);
    if (eps.length === 0) {
      els.trendsEndpointsBody.innerHTML =
        '<tr><td colspan="12" class="muted">No requests found in this window.</td></tr>';
    } else {
      els.trendsEndpointsBody.innerHTML = eps
        .map((e) => {
          const isActive = state.trendsEndpoint && state.trendsEndpoint === e.endpoint;
          const errBadge =
            e.error_requests > 0
              ? `<span class="badge badge-err">${e.error_rate_pct.toFixed(1)}%</span>`
              : '<span class="muted">0%</span>';
          const n1Badge =
            e.n_plus_one_requests > 0
              ? `<span class="badge badge-err">${e.n_plus_one_requests}</span>`
              : '<span class="muted">0</span>';
          const canCmp = e.slowest_trace_id > 0 && e.last_trace_id > 0 && e.slowest_trace_id !== e.last_trace_id;
          return `
            <tr class="clickable-row${isActive ? " trends-row-active" : ""}" data-trends-ep="${esc(e.endpoint)}" title="Click to filter Trends to ${esc(e.endpoint)}">
              <td class="trends-ep-cell" title="${esc(e.endpoint)}">${esc(e.endpoint)}</td>
              <td class="num"><strong>${e.request_count}</strong></td>
              <td class="num">${fmtDur(e.p50_ns)}</td>
              <td class="num"><strong>${fmtDur(e.p95_ns)}</strong></td>
              <td class="num">${fmtDur(e.p99_ns)}</td>
              <td class="num">${fmtDur(e.avg_ns)}</td>
              <td class="num">${fmtDur(e.total_ns)}</td>
              <td class="num">${fmtTrendPctHtml(e.has_trend, e.trend_p50_pct)}</td>
              <td class="num">${errBadge}</td>
              <td class="num">${n1Badge}</td>
              <td class="num">${fmtMem(e.avg_memory_bytes)}</td>
              <td>
                <div class="trends-actions">
                  <button class="btn btn-xs" data-trends-inspect="${e.slowest_trace_id}" title="Inspect slowest trace #${e.slowest_trace_id}">Slowest</button>
                  <button class="btn btn-xs" data-trends-inspect="${e.last_trace_id}" title="Inspect latest trace #${e.last_trace_id}">Latest</button>
                  ${canCmp ? `<button class="btn btn-xs" data-trends-cmp-base="${e.last_trace_id}" data-trends-cmp-target="${e.slowest_trace_id}" title="Compare latest #${e.last_trace_id} vs slowest #${e.slowest_trace_id}">Diff</button>` : ""}
                </div>
              </td>
            </tr>`;
        })
        .join("");
    }

    // Top SQL table
    const topSql = data.top_sql || [];
    els.trendsSqlBadge.textContent = String(topSql.length);
    if (topSql.length === 0) {
      els.trendsSqlBody.innerHTML =
        '<tr><td colspan="11" class="muted">No SQL query stats recorded in this window.</td></tr>';
    } else {
      els.trendsSqlBody.innerHTML = topSql
        .map((q) => {
          const origin = q.origin_file ? `${q.origin_file}:${q.origin_line}` : "-";
          const n1Html =
            q.n_plus_one_requests > 0
              ? `<span class="badge badge-err">${q.n_plus_one_requests}</span>`
              : '<span class="muted">0</span>';
          const errHtml =
            q.error_count > 0
              ? `<span class="badge badge-err">${q.error_count}</span>`
              : '<span class="muted">0</span>';
          return `
            <tr>
              <td>${renderSqlDriverBadge(q.driver)}</td>
              <td class="num"><strong>${q.total_executions}</strong></td>
              <td class="num">${q.request_count}</td>
              <td class="num">${n1Html}</td>
              <td class="num">${errHtml}</td>
              <td class="num"><strong>${fmtDur(q.total_ns)}</strong></td>
              <td class="num">${fmtDur(q.avg_ns)}</td>
              <td class="num">${fmtDur(q.max_ns)}</td>
              <td title="${esc(q.origin_func || "")}">${esc(origin)}</td>
              <td class="sql-cell" title="${esc(q.fingerprint)}">${esc(q.fingerprint)}</td>
              <td><button class="btn btn-xs" data-trends-inspect="${q.sample_trace_id}" data-trends-tab="database">Inspect</button></td>
            </tr>`;
        })
        .join("");
    }

    // Top HTTP table
    const topHttp = data.top_http || [];
    els.trendsHttpBadge.textContent = String(topHttp.length);
    if (topHttp.length === 0) {
      els.trendsHttpBody.innerHTML =
        '<tr><td colspan="11" class="muted">No outbound HTTP stats recorded in this window.</td></tr>';
    } else {
      els.trendsHttpBody.innerHTML = topHttp
        .map((h) => {
          const errHtml =
            h.error_count > 0
              ? `<span class="badge badge-err">${h.error_count} (${h.error_rate_pct.toFixed(0)}%)</span>`
              : '<span class="muted">0</span>';
          const repHtml =
            h.repeated_requests > 0
              ? `<span class="badge badge-warn">${h.repeated_requests}</span>`
              : '<span class="muted">0</span>';
          return `
            <tr>
              <td><span class="method-tag">${esc(h.method)}</span></td>
              <td>${esc(h.host)}</td>
              <td class="net-target-cell" title="${esc(h.endpoint)}">${esc(h.endpoint)}</td>
              <td class="num"><strong>${h.total_calls}</strong></td>
              <td class="num">${h.request_count}</td>
              <td class="num">${errHtml}</td>
              <td class="num">${repHtml}</td>
              <td class="num"><strong>${fmtDur(h.total_ns)}</strong></td>
              <td class="num">${fmtDur(h.avg_ns)}</td>
              <td class="num">${fmtDur(h.max_ns)}</td>
              <td><button class="btn btn-xs" data-trends-inspect="${h.sample_trace_id}" data-trends-tab="network">Inspect</button></td>
            </tr>`;
        })
        .join("");
    }

    // Top Redis table
    const topRedis = data.top_redis || [];
    els.trendsRedisBadge.textContent = String(topRedis.length);
    if (topRedis.length === 0) {
      els.trendsRedisBody.innerHTML =
        '<tr><td colspan="12" class="muted">No Redis stats recorded in this window.</td></tr>';
    } else {
      els.trendsRedisBody.innerHTML = topRedis
        .map((r) => {
          const hrHtml =
            r.hit_rate_pct !== null && r.hit_rate_pct !== undefined
              ? `<span class="badge ${r.hit_rate_pct >= 80 ? "badge-ok" : r.hit_rate_pct >= 50 ? "badge-warn" : "badge-err"}">${r.hit_rate_pct.toFixed(1)}%</span>`
              : '<span class="muted">N/A</span>';
          const errHtml =
            r.error_count > 0
              ? `<span class="badge badge-err">${r.error_count}</span>`
              : '<span class="muted">0</span>';
          const repHtml =
            r.repeated_requests > 0
              ? `<span class="badge badge-warn">${r.repeated_requests}</span>`
              : '<span class="muted">0</span>';
          return `
            <tr>
              <td><span class="badge badge-redis">${esc(r.client || "redis")}</span></td>
              <td class="mono"><strong>${esc(r.command)}</strong></td>
              <td class="net-target-cell mono" title="${esc(r.key_pattern)}">${esc(r.key_pattern || "(none)")}</td>
              <td class="num"><strong>${r.total_calls}</strong></td>
              <td class="num">${r.request_count}</td>
              <td class="num" title="Hits: ${r.hit_count} / Misses: ${r.miss_count}">${hrHtml}</td>
              <td class="num">${errHtml}</td>
              <td class="num">${repHtml}</td>
              <td class="num"><strong>${fmtDur(r.total_ns)}</strong></td>
              <td class="num">${fmtDur(r.avg_ns)}</td>
              <td class="num">${fmtDur(r.max_ns)}</td>
              <td><button class="btn btn-xs" data-trends-inspect="${r.sample_trace_id}" data-trends-tab="redis">Inspect</button></td>
            </tr>`;
        })
        .join("");
    }

    // Slowest / Recent traces table
    const traceRows =
      state.trendsTraceMode === "recent" ? data.recent_traces || [] : data.slowest_traces || [];
    if (traceRows.length === 0) {
      els.trendsTracesBody.innerHTML =
        '<tr><td colspan="10" class="muted">No sample traces in this window.</td></tr>';
    } else {
      els.trendsTracesBody.innerHTML = traceRows
        .map((t) => {
          const badges = [];
          if ((t.uncaught_count || 0) > 0) badges.push('<span class="badge badge-err">UNCAUGHT</span>');
          else if ((t.error_count || 0) > 0) badges.push(`<span class="badge badge-warn">${t.error_count} err</span>`);
          if ((t.n_plus_one_count || 0) > 0) badges.push('<span class="badge badge-err">N+1</span>');
          if ((t.query_errors || 0) > 0) badges.push(`<span class="badge badge-err">${t.query_errors} SQL err</span>`);
          if ((t.http_errors || 0) > 0) badges.push(`<span class="badge badge-err">${t.http_errors} HTTP err</span>`);
          if ((t.redis_errors || 0) > 0) badges.push(`<span class="badge badge-err">${t.redis_errors} Redis err</span>`);
          if (t.incomplete) badges.push('<span class="badge badge-warn">incomplete</span>');
          if (badges.length === 0) badges.push('<span class="badge badge-ok">ok</span>');
          return `
            <tr class="clickable-row" data-trends-inspect="${t.id}">
              <td class="num mono">#${t.id}</td>
              <td><span class="method-tag">${esc(t.method)}</span></td>
              <td class="trends-ep-cell" title="${esc(t.uri)}">${esc(t.uri)}</td>
              <td class="num"><strong>${fmtDur(t.duration_ns)}</strong></td>
              <td class="num">${fmtMem(t.peak_memory_bytes)}</td>
              <td class="num">${t.query_count || 0}</td>
              <td class="num">${t.http_count || 0}</td>
              <td class="num">${t.redis_count || 0}</td>
              <td>${badges.join(" ")}</td>
              <td><button class="btn btn-xs" data-trends-inspect="${t.id}">Inspect</button></td>
            </tr>`;
        })
        .join("");
    }

    renderTrendsChart();
  }

  function inspectTraceFromTrends(traceId, targetTab = null) {
    if (!traceId) return;
    if (targetTab) {
      activateTab(targetTab);
    }
    closeTrends(false);
    selectTrace(traceId);
  }

  async function comparePairFromTrends(baseId, targetId) {
    if (!baseId || !targetId || baseId === targetId) return;
    cancelBaselineHydration();
    const cached = state.traces.find((t) => t.id === baseId);
    if (cached) {
      state.baseline = makeBaselineFromSummary(cached);
    } else {
      state.baseline = {
        id: baseId,
        summary_loaded: false,
        method: "",
        uri: `#${baseId}`,
        duration_ns: 0,
        peak_memory_bytes: 0,
        has_memory: false,
        has_total_net_memory: false,
        total_net_memory_bytes: null,
        mem_loaded: false,
        total_calls: 0,
        total_queries: 0,
        total_query_ns: 0,
        n_plus_one_groups: 0,
        query_errors: 0,
        total_http_requests: 0,
        total_http_ns: 0,
        http_errors: 0,
        repeated_http_groups: 0,
        total_errors: 0,
        uncaught_count: 0,
        has_error_capture: false,
        errors_truncated: false,
        err_loaded: false,
        total_redis: 0,
        total_redis_ns: 0,
        redis_errors: 0,
        has_redis_capture: false,
        redis_truncated: false,
        redis_loaded: false,
      };
    }
    state.compareData = null;
    state.dirtyTabs.compare = true;
    activateTab("compare");
    closeTrends(false);
    selectTrace(targetId);
    if (!state.baseline.mem_loaded || !state.baseline.err_loaded || !state.baseline.redis_loaded) {
      hydrateBaselineMemory(baseId);
    }
  }

  // ---- SSE Live Stream ----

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
        if (state.livePaused) {
          state.pendingLiveTraces = [t, ...state.pendingLiveTraces.filter((x) => x.id !== t.id)].slice(0, 200);
          updatePauseButton();
          return;
        }
        // Storage describes the whole database, independent of sidebar filters.
        scheduleStorageFetch();
        scheduleTrendsFetch();
        if (t.trace_id && state.detail?.summary?.trace_id === t.trace_id) {
          loadDistributed(t.trace_id);
        }
        const filter = els.filterUri.value.trim().toLowerCase();
        if (filter && !t.uri.toLowerCase().includes(filter)) {
          return;
        }
        if (state.quickFilter === "triggered" && !(t.trigger_flags || 0)) {
          return;
        }
        if (state.quickFilter === "pinned" && !t.pinned) {
          return;
        }
        state.traces = [t, ...state.traces.filter((x) => x.id !== t.id)].slice(0, 200);
        renderTraceList();
        if (state.selectedId === null) {
          selectTrace(t.id);
        }
      } catch (_) {
        // Ignore malformed event payloads.
      }
    });
    es.addEventListener("storage", (ev) => {
      try {
        ++state.storageSeq;
        const data = JSON.parse(ev.data);
        state.storage = data;
        renderStoragePanel();

        if (data.pin_change && data.pin_change.id) {
          const pid = Number(data.pin_change.id);
          const pval = Boolean(data.pin_change.pinned);
          if (state.selectedId === pid && !state.detail) state.pendingDetailPin = pval;
          for (const t of state.traces) {
            if (t.id === pid) t.pinned = pval;
          }
          for (const t of state.pendingLiveTraces) {
            if (t.id === pid) t.pinned = pval;
          }
          if (state.detail && state.detail.summary && state.detail.summary.id === pid) {
            state.detail.summary.pinned = pval;
            updatePinTraceUI();
          }
          renderTraceList();
          // A response already in flight can predate this pin change.
          if (state.listAbort || (state.quickFilter === "pinned" && !state.livePaused)) {
            fetchTraces(state.livePaused, true);
          }
        } else if (state.livePaused) {
          state.liveNeedsResync = true;
        } else {
          // Clear also publishes a storage snapshot with just_deleted=0.
          fetchTraces(false, true);
          scheduleTrendsFetch();
          if (state.detail?.summary?.trace_id) loadDistributed(state.detail.summary.trace_id);
        }
      } catch (_) {
        // Ignore malformed event payloads.
      }
    });
  }

  // ---- Insights Tab (GET /api/traces/{id}/diagnosis) ----

  function updateInsightsBadge() {
    const el = els.tabInsightsBadge;
    if (!el) return;
    if (!state.detail) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    if (state.diagnosisError) {
      el.textContent = "!";
      el.className = "badge badge-err";
      return;
    }
    if (!state.diagnosisData || !state.diagnosisData.summary) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    const s = state.diagnosisData.summary;
    const total = s.total_diagnostics || 0;
    el.textContent = String(total);
    if (total === 0) {
      el.className = "badge badge-ok";
    } else if ((s.critical_count || 0) > 0) {
      el.className = "badge badge-err";
    } else if ((s.warning_count || 0) > 0) {
      el.className = "badge badge-warn";
    } else {
      el.className = "badge badge-accent";
    }
  }

  function refreshDiagnosisUI() {
    updateInsightsBadge();
    state.dirtyTabs.insights = state.activeTab !== "insights";
    if (!state.dirtyTabs.insights) renderInsights();
  }

  async function loadDiagnosis(traceId) {
    if (!traceId || state.selectedId !== traceId) return;
    if (state.diagnosisAbort) state.diagnosisAbort.abort();
    const controller = new AbortController();
    state.diagnosisAbort = controller;
    const seq = ++state.diagnosisSeq;
    state.diagnosisLoading = true;
    state.diagnosisError = "";
    refreshDiagnosisUI();

    try {
      const resp = await fetch(`/api/traces/${traceId}/diagnosis`, { signal: controller.signal });
      if (seq !== state.diagnosisSeq || state.selectedId !== traceId) return;
      if (!resp.ok) {
        state.diagnosisError = `Diagnosis request failed (HTTP ${resp.status}).`;
        state.diagnosisData = null;
        return;
      }
      const data = await resp.json();
      if (seq !== state.diagnosisSeq || state.selectedId !== traceId) return;
      state.diagnosisData = data;
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq === state.diagnosisSeq && state.selectedId === traceId) {
        state.diagnosisData = null;
        state.diagnosisError = "Failed to load trace insights.";
      }
    } finally {
      if (seq === state.diagnosisSeq && state.selectedId === traceId) {
        state.diagnosisAbort = null;
        state.diagnosisLoading = false;
        refreshDiagnosisUI();
      }
    }
  }

  function insightSevBadgeHtml(sev) {
    if (sev === "critical") return '<span class="badge badge-err">CRITICAL</span>';
    if (sev === "warning") return '<span class="badge badge-warn">WARNING</span>';
    return '<span class="badge badge-accent">INFO</span>';
  }

  function insightConfBadgeHtml(conf) {
    if (conf === "high") return '<span class="badge badge-ok">high conf</span>';
    if (conf === "medium") return '<span class="badge badge-warn">medium conf</span>';
    return '<span class="badge badge-muted">low conf</span>';
  }

  function insightPrimaryLabel(kind) {
    const labels = {
      database: "Database",
      network: "Network",
      redis: "Redis",
      php: "PHP Execution",
      memory: "Memory",
      errors: "Errors & Exceptions",
      mixed: "Mixed",
      none: "Healthy",
    };
    return labels[kind] || kind || "Healthy";
  }

  function validRelatedForDiagnostic(d) {
    const detail = state.detail;
    const queries = (detail && detail.queries) || [];
    const httpReqs = (detail && detail.http_requests) || [];
    const redisCmds = (detail && detail.redis_commands) || [];
    const errors = (detail && detail.errors) || [];
    const symbols = (detail && detail.symbols) || {};
    const relNodes = (d.related_nodes || []).filter((id) => state.nodesById.has(id));
    const relQueries = (d.related_queries || []).filter((i) => i >= 0 && i < queries.length);
    const relHttp = (d.related_http || []).filter((i) => i >= 0 && i < httpReqs.length);
    const relRedis = (d.related_redis || []).filter((i) => i >= 0 && i < redisCmds.length);
    const relSymbols = (d.related_symbols || []).filter((id) => Boolean(symbols[String(id)]));
    const relErrors = (d.related_errors || []).filter((i) => i >= 0 && i < errors.length);
    return { relNodes, relQueries, relHttp, relRedis, relSymbols, relErrors };
  }

  function buildInsightActionsHtml(d, idx) {
    const { relNodes, relQueries, relHttp, relRedis, relSymbols, relErrors } = validRelatedForDiagnostic(d);
    const hasMem = detailHasMemory();
    const btns = [];

    if (d.category === "errors") {
      if (relErrors.length > 0 || ((state.detail && state.detail.errors) || []).length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="errors" data-ins-idx="${idx}">View Errors</button>`);
      }
      if (relErrors.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-errors" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
    } else if (d.category === "redis") {
      if (relRedis.length > 0 || ((state.detail && state.detail.redis_commands) || []).length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="redis" data-ins-idx="${idx}">View Redis</button>`);
      }
      if (relRedis.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-redis" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
    } else if (d.category === "database") {
      if (relQueries.length > 0 || ((state.detail && state.detail.queries) || []).length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="database" data-ins-idx="${idx}">View Queries</button>`);
      }
      if (relQueries.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-queries" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
    } else if (d.category === "network") {
      if (relHttp.length > 0 || ((state.detail && state.detail.http_requests) || []).length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="network" data-ins-idx="${idx}">View Network</button>`);
      }
      if (relHttp.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-http" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
    } else if (d.category === "php") {
      if (relNodes.length > 0 || relSymbols.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-node" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
      if (relNodes.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="tree-node" data-ins-idx="${idx}">View Call Tree</button>`);
      }
      if (relSymbols.length > 0 || ((state.detail && state.detail.hotspots) || []).length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="hotspots" data-ins-idx="${idx}">View Hotspots</button>`);
      }
    } else if (d.category === "memory") {
      if (hasMem) {
        btns.push(`<button class="btn btn-sm" data-ins-action="mem-flame" data-ins-idx="${idx}">Memory Flame Graph</button>`);
        if (d.rule_id === "mem.churn") {
          btns.push(`<button class="btn btn-sm" data-ins-action="mem-flame-released" data-ins-idx="${idx}">Released Flame</button>`);
        }
        btns.push(`<button class="btn btn-sm" data-ins-action="mem-hotspots" data-ins-idx="${idx}">Memory Hotspots</button>`);
      }
      if (relNodes.length > 0 || relSymbols.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-node" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
    } else {
      // Request-level diagnostics (e.g., req.truncated_trace)
      if (relNodes.length > 0) {
        btns.push(`<button class="btn btn-sm" data-ins-action="timeline-node" data-ins-idx="${idx}">Jump to Timeline</button>`);
      }
      if (state.detail && state.detail.analysis && state.detail.analysis.queries_truncated) {
        btns.push(`<button class="btn btn-sm" data-ins-action="database" data-ins-idx="${idx}">View Queries</button>`);
      }
      if (state.detail && state.detail.analysis && state.detail.analysis.http_truncated) {
        btns.push(`<button class="btn btn-sm" data-ins-action="network" data-ins-idx="${idx}">View Network</button>`);
      }
      if (state.detail && state.detail.analysis && state.detail.analysis.redis_truncated) {
        btns.push(`<button class="btn btn-sm" data-ins-action="redis" data-ins-idx="${idx}">View Redis</button>`);
      }
    }

    if (btns.length === 0) return "";
    return `<div class="insight-actions">${btns.join("")}</div>`;
  }

  function resetEmptyInsightIntersection(changed) {
    const category = state.insightsCategoryFilter;
    const severity = state.insightsSeverityFilter;
    if (category === "all" || severity === "all") return;
    const items = state.diagnosisData?.diagnostics || [];
    if (items.some((d) => d.category === category && d.severity === severity)) return;
    if (changed === "category") state.insightsSeverityFilter = "all";
    else state.insightsCategoryFilter = "all";
  }

  function renderInsights() {
    const root = els.insightsRoot;
    const d = state.detail;
    if (!root) return;
    if (!d) {
      root.innerHTML = "";
      return;
    }

    if (state.diagnosisLoading) {
      root.innerHTML = `<div class="compare-empty">Analyzing trace #${esc(d.summary.id)}...</div>`;
      return;
    }

    if (state.diagnosisError || !state.diagnosisData) {
      root.innerHTML = `
        <div class="compare-empty">
          <div>${esc(state.diagnosisError || "No diagnosis data available.")}</div>
          <div class="compare-controls">
            <button class="btn btn-sm btn-primary" data-insights-retry>Retry</button>
          </div>
        </div>`;
      return;
    }

    const diag = state.diagnosisData;
    const s = diag.summary || {};
    const bd = s.breakdown || {};
    const allDiags = diag.diagnostics || [];

    const heroSev =
      (s.critical_count || 0) > 0
        ? "sev-critical"
        : (s.warning_count || 0) > 0
          ? "sev-warning"
          : (s.total_diagnostics || 0) > 0
            ? "sev-info"
            : "sev-clean";

    const partialOnly = s.incomplete_trace && s.primary_bottleneck === "none";
    const primaryBadgeClass =
      partialOnly ? "badge-warn" : s.primary_bottleneck === "none"
        ? "badge-ok"
        : (s.critical_count || 0) > 0
          ? "badge-err"
          : "badge-warn";

    const sevSummaryBadges = [];
    if ((s.critical_count || 0) > 0) {
      sevSummaryBadges.push(`<span class="badge badge-err">${s.critical_count} Critical</span>`);
    }
    if ((s.warning_count || 0) > 0) {
      sevSummaryBadges.push(
        `<span class="badge badge-warn">${s.warning_count} ${s.warning_count === 1 ? "Warning" : "Warnings"}</span>`
      );
    }
    if ((s.info_count || 0) > 0) {
      sevSummaryBadges.push(`<span class="badge badge-accent">${s.info_count} Info</span>`);
    }
    if (sevSummaryBadges.length === 0) {
      sevSummaryBadges.push('<span class="badge badge-ok">0 Issues</span>');
    }

    const dbPct = clamp(Number(bd.database_pct) || 0, 0, 100);
    const netPct = clamp(Number(bd.network_pct) || 0, 0, 100);
    const redisPct = clamp(Number(bd.redis_pct) || 0, 0, 100);
    const phpPct = clamp(Number(bd.php_other_pct) || 0, 0, 100);
    const showRedisBar = (bd.redis_wall_ns || 0) > 0 || (d.redis_commands && d.redis_commands.length > 0);
    const dbSumHint =
      (bd.database_sum_ns || 0) > (bd.database_wall_ns || 0)
        ? ` <span class="muted">(sum ${fmtDur(bd.database_sum_ns)})</span>`
        : "";
    const netSumHint =
      (bd.network_sum_ns || 0) > (bd.network_wall_ns || 0)
        ? ` <span class="muted">(sum ${fmtDur(bd.network_sum_ns)})</span>`
        : "";
    const redisSumHint =
      (bd.redis_sum_ns || 0) > (bd.redis_wall_ns || 0)
        ? ` <span class="muted">(sum ${fmtDur(bd.redis_sum_ns)})</span>`
        : "";
    const overlapHtml =
      (bd.io_overlap_ns || 0) > 0
        ? `<div class="insights-overlap-note">I/O overlap: <strong>${fmtDur(bd.io_overlap_ns)}</strong> (${Number(bd.io_overlap_pct || 0).toFixed(1)}% of wall). Domain percentages reflect union wall-clock and may exceed 100% when I/O runs concurrently.</div>`
        : "";

    // Build category and severity counts; auto-reset filter if active filter has 0 items.
    const catCounts = { all: allDiags.length, errors: 0, database: 0, network: 0, redis: 0, php: 0, memory: 0, request: 0 };
    const sevCounts = { all: allDiags.length, critical: 0, warning: 0, info: 0 };
    for (const item of allDiags) {
      if (catCounts[item.category] !== undefined) catCounts[item.category]++;
      if (sevCounts[item.severity] !== undefined) sevCounts[item.severity]++;
    }
    if (state.insightsCategoryFilter !== "all" && (catCounts[state.insightsCategoryFilter] || 0) === 0) {
      state.insightsCategoryFilter = "all";
    }
    if (state.insightsSeverityFilter !== "all" && (sevCounts[state.insightsSeverityFilter] || 0) === 0) {
      state.insightsSeverityFilter = "all";
    }

    const catDefs = [
      ["all", "All"],
      ["errors", "Errors"],
      ["database", "Database"],
      ["network", "Network"],
      ["redis", "Redis"],
      ["php", "PHP"],
      ["memory", "Memory"],
      ["request", "Request"],
    ];
    const catChipsHtml = catDefs
      .filter(([k]) => k === "all" || catCounts[k] > 0)
      .map(
        ([k, lbl]) =>
          `<button class="chip${state.insightsCategoryFilter === k ? " active" : ""}" data-ins-cat="${k}">${lbl} (${catCounts[k]})</button>`
      )
      .join("");

    const sevDefs = [
      ["all", "All Severities"],
      ["critical", "Critical"],
      ["warning", "Warning"],
      ["info", "Info"],
    ];
    const sevChipsHtml = sevDefs
      .filter(([k]) => k === "all" || sevCounts[k] > 0)
      .map(
        ([k, lbl]) =>
          `<button class="chip${state.insightsSeverityFilter === k ? " active" : ""}" data-ins-sev="${k}">${lbl}${k === "all" ? "" : ` (${sevCounts[k]})`}</button>`
      )
      .join("");

    const filtered = [];
    for (let i = 0; i < allDiags.length; i++) {
      const item = allDiags[i];
      if (state.insightsCategoryFilter !== "all" && item.category !== state.insightsCategoryFilter) continue;
      if (state.insightsSeverityFilter !== "all" && item.severity !== state.insightsSeverityFilter) continue;
      filtered.push({ item, origIdx: i });
    }

    const cardsHtml =
      allDiags.length === 0
        ? `<div class="insights-clean-card">No significant bottlenecks detected across PHP, Database, Network, and Memory rules for this trace.</div>`
        : filtered.length === 0
          ? `<div class="compare-empty">No diagnostics match the active filters.</div>`
          : `<div class="insights-list">${filtered
              .map(({ item, origIdx }) => {
                const sevCls = `sev-${item.severity || "info"}`;
                const originStr = item.origin_file
                  ? `${item.origin_file}${item.origin_line > 0 ? `:${item.origin_line}` : ""}${item.origin_func ? ` (${item.origin_func})` : ""}`
                  : item.origin_func || "";
                const evHtml =
                  item.evidence && item.evidence.length > 0
                    ? `<div class="insight-evidence">${item.evidence
                        .map(
                          (ev) =>
                            `<span class="evidence-chip"><span class="ev-k">${esc(ev.key)}</span><span class="ev-v">${esc(ev.value)}</span></span>`
                        )
                        .join("")}</div>`
                    : "";
                const adviceHtml = item.recommendation
                  ? `<div class="insight-advice">${esc(item.recommendation)}</div>`
                  : "";
                const truncTag = item.truncated_evidence
                  ? '<span class="badge badge-warn">truncated</span>'
                  : "";
                const actionsHtml = buildInsightActionsHtml(item, origIdx);

                return `
                  <article class="insight-card ${sevCls}" data-rule-id="${esc(item.rule_id)}">
                    <div class="insight-head">
                      <div class="insight-title-row">
                        <span class="impact-score ${sevCls}" title="Impact score (0-100)">${esc(item.impact_score)}</span>
                        <span class="insight-title">${esc(item.title)}</span>
                      </div>
                      <div class="insight-meta">
                        ${insightSevBadgeHtml(item.severity)}
                        <span class="badge badge-muted">${esc(item.category)}</span>
                        ${insightConfBadgeHtml(item.confidence)}
                        ${truncTag}
                        <span class="insight-rule-id">${esc(item.rule_id)}</span>
                      </div>
                    </div>
                    ${originStr ? `<div class="insight-origin">${esc(originStr)}</div>` : ""}
                    <div class="insight-desc">${esc(item.description)}</div>
                    ${adviceHtml}
                    ${evHtml}
                    ${actionsHtml}
                  </article>`;
              })
              .join("")}</div>`;

    const toolbarHtml =
      allDiags.length > 0
        ? `
          <div class="insights-toolbar">
            <div class="insights-filter-group">${catChipsHtml}</div>
            <div class="insights-filter-group">${sevChipsHtml}</div>
          </div>`
        : "";

    root.innerHTML = `
      <div class="insights-hero ${heroSev}">
        <div class="insights-hero-main">
          <div class="insights-hero-badges">
            <span class="badge ${primaryBadgeClass}">${esc(partialOnly ? "Partial data" : insightPrimaryLabel(s.primary_bottleneck))}</span>
            ${insightConfBadgeHtml(s.confidence)}
            ${s.incomplete_trace ? '<span class="badge badge-warn">incomplete trace</span>' : ""}
            ${(s.max_impact_score || 0) > 0 ? `<span class="badge badge-muted">max impact ${s.max_impact_score}</span>` : ""}
          </div>
          <div class="insights-headline">${esc(s.headline || "Trace diagnosis")}</div>
        </div>
        <div class="insights-hero-right">
          ${sevSummaryBadges.join(" ")}
          <button class="btn btn-sm" data-insights-copy-json title="Copy full diagnosis JSON">Copy JSON</button>
        </div>
      </div>

      <div class="insights-breakdown">
        <div class="insights-breakdown-head">
          <span>Wall-Clock Breakdown</span>
          <span class="muted">Request wall: ${fmtDur(bd.request_wall_ns || 0)}</span>
        </div>
        <div class="insights-bar-row">
          <span class="insights-bar-label">Database</span>
          <div class="insights-bar-track"><div class="insights-bar-fill bar-db" style="width:${dbPct.toFixed(1)}%"></div></div>
          <span class="insights-bar-val">${fmtDur(bd.database_wall_ns || 0)} · ${dbPct.toFixed(1)}%${dbSumHint}</span>
        </div>
        <div class="insights-bar-row">
          <span class="insights-bar-label">Network</span>
          <div class="insights-bar-track"><div class="insights-bar-fill bar-net" style="width:${netPct.toFixed(1)}%"></div></div>
          <span class="insights-bar-val">${fmtDur(bd.network_wall_ns || 0)} · ${netPct.toFixed(1)}%${netSumHint}</span>
        </div>
        ${
          showRedisBar
            ? `<div class="insights-bar-row">
          <span class="insights-bar-label">Redis</span>
          <div class="insights-bar-track"><div class="insights-bar-fill bar-redis" style="width:${redisPct.toFixed(1)}%"></div></div>
          <span class="insights-bar-val">${fmtDur(bd.redis_wall_ns || 0)} · ${redisPct.toFixed(1)}%${redisSumHint}</span>
        </div>`
            : ""
        }
        <div class="insights-bar-row">
          <span class="insights-bar-label">PHP / Other</span>
          <div class="insights-bar-track"><div class="insights-bar-fill bar-php" style="width:${phpPct.toFixed(1)}%"></div></div>
          <span class="insights-bar-val">${fmtDur(bd.php_other_wall_ns || 0)} · ${phpPct.toFixed(1)}%</span>
        </div>
        ${overlapHtml}
      </div>

      ${toolbarHtml}
      ${cardsHtml}`;
  }

  function applyHotspotSortHeader(sortKey) {
    state.sortKey = sortKey;
    state.sortDesc = true;
    document.querySelectorAll("#tab-hotspots .data-table th").forEach((th) => {
      th.classList.toggle("sorted", th.dataset.sort === sortKey);
    });
  }

  function pickBestNodeId(relNodes, diagnostic) {
    // Core ranks high-self nodes by adjusted self time after blocking I/O subtraction.
    if (diagnostic.rule_id === "php.high_self_time") return relNodes[0];
    const category = diagnostic.category;
    let bestId = relNodes[0];
    let bestScore = -1;
    for (const nid of relNodes) {
      const n = state.nodesById.get(nid);
      if (!n) continue;
      const sc =
        category === "memory"
          ? Math.abs(n.self_memory_bytes || 0)
          : Math.max(n.observed_self_ns || 0, n.wall_ns || 0);
      if (sc > bestScore) {
        bestScore = sc;
        bestId = nid;
      }
    }
    return bestId;
  }

  function handleInsightNavigation(action, diagIdx) {
    if (!state.detail || !state.diagnosisData) return;
    const d = (state.diagnosisData.diagnostics || [])[diagIdx];
    if (!d) return;
    const { relNodes, relQueries, relHttp, relRedis, relSymbols, relErrors } = validRelatedForDiagnostic(d);

    if (action === "redis") {
      state.redisFilter = "all";
      state.highlightedRedisIndices = new Set(relRedis);
      state.dirtyTabs.redis = true;
      activateTab("redis");
      const firstRow = els.redisListBody && els.redisListBody.querySelector("tr.row-highlight");
      if (firstRow) firstRow.scrollIntoView({ block: "center" });
      return;
    }

    if (action === "timeline-redis" && relRedis.length > 0) {
      const cmds = state.detail.redis_commands || [];
      let minStart = Infinity;
      let maxEnd = 0;
      for (const idx of relRedis) {
        const rc = cmds[idx];
        if (!rc) continue;
        if (rc.start_ns < minStart) minStart = rc.start_ns;
        const end = rc.start_ns + Math.max(1, rc.duration_ns);
        if (end > maxEnd) maxEnd = end;
      }
      if (!Number.isFinite(minStart)) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const span = Math.max(1, maxEnd - minStart);
      const pad = Math.max(span * 0.2, 20_000);
      state.selectedSpan = { type: "redis", redisIdx: relRedis[0] };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(Math.max(0, minStart - pad), Math.min(activeTotalDurNs(), maxEnd + pad));
      return;
    }

    if (action === "errors") {
      state.highlightedErrorIndices = new Set(relErrors);
      state.dirtyTabs.errors = true;
      activateTab("errors");
      const firstRow = els.errListBody && els.errListBody.querySelector("tr.row-highlight");
      if (firstRow) firstRow.scrollIntoView({ block: "center" });
      return;
    }

    if (action === "timeline-errors" && relErrors.length > 0) {
      const errs = state.detail.errors || [];
      const firstErr = errs[relErrors[0]];
      if (!firstErr) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const totalDur = activeTotalDurNs();
      const pad = Math.max(totalDur * 0.06, 50_000);
      state.selectedSpan = { type: "err", errIdx: relErrors[0] };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(
        Math.max(0, firstErr.timestamp_ns - pad),
        Math.min(totalDur, firstErr.timestamp_ns + pad)
      );
      return;
    }

    if (action === "database") {
      state.highlightedQueryIndices = new Set(relQueries);
      state.dirtyTabs.database = true;
      activateTab("database");
      const firstRow = els.dbQueriesBody.querySelector("tr.row-highlight");
      if (firstRow) firstRow.scrollIntoView({ block: "center" });
      return;
    }

    if (action === "timeline-queries" && relQueries.length > 0) {
      const queries = state.detail.queries || [];
      let minStart = Infinity;
      let maxEnd = 0;
      for (const idx of relQueries) {
        const q = queries[idx];
        if (!q) continue;
        if (q.start_ns < minStart) minStart = q.start_ns;
        const end = q.start_ns + Math.max(1, q.duration_ns);
        if (end > maxEnd) maxEnd = end;
      }
      if (!Number.isFinite(minStart)) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const span = Math.max(1, maxEnd - minStart);
      const pad = Math.max(span * 0.2, 20_000);
      state.selectedSpan = { type: "sql", queryIdx: relQueries[0] };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(Math.max(0, minStart - pad), Math.min(activeTotalDurNs(), maxEnd + pad));
      return;
    }

    if (action === "network") {
      state.highlightedHttpIndices = new Set(relHttp);
      state.dirtyTabs.network = true;
      activateTab("network");
      const firstRow = els.netWaterfallBody.querySelector("tr.row-highlight");
      if (firstRow) firstRow.scrollIntoView({ block: "center" });
      return;
    }

    if (action === "timeline-http" && relHttp.length > 0) {
      const reqs = state.detail.http_requests || [];
      let minStart = Infinity;
      let maxEnd = 0;
      for (const idx of relHttp) {
        const h = reqs[idx];
        if (!h) continue;
        if (h.start_ns < minStart) minStart = h.start_ns;
        const end = h.start_ns + Math.max(1, h.duration_ns);
        if (end > maxEnd) maxEnd = end;
      }
      if (!Number.isFinite(minStart)) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const span = Math.max(1, maxEnd - minStart);
      const pad = Math.max(span * 0.15, 20_000);
      state.selectedSpan = { type: "http", httpIdx: relHttp[0] };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(Math.max(0, minStart - pad), Math.min(activeTotalDurNs(), maxEnd + pad));
      return;
    }

    if (action === "timeline-node") {
      if (relNodes.length > 0) {
        const bestId = pickBestNodeId(relNodes, d);
        const n = state.nodesById.get(bestId);
        if (!n) return;
        if (state.viewMode !== "timeline") setViewMode("timeline");
        state.selectedSpan = { type: "php", nodeId: bestId };
        state.rangeSelect = null;
        state.dirtyTabs.flame = true;
        activateTab("flame");
        const dur = Math.max(1, n.end_ns - n.start_ns);
        const pad = Math.max(dur * 0.2, 10_000);
        renderSpanInspector();
        zoomToSelectedSpan(Math.max(0, n.start_ns - pad), Math.min(activeTotalDurNs(), n.end_ns + pad));
        return;
      }
      if (relSymbols.length > 0) {
        const sym = state.detail.symbols[String(relSymbols[0])];
        if (sym) jumpToSymbolInTimeline(sym.name, sym.filename || "");
      }
      return;
    }

    if (action === "tree-node" && relNodes.length > 0) {
      revealNodeInCallTree(pickBestNodeId(relNodes, d));
      return;
    }

    if (action === "hotspots" || action === "mem-hotspots") {
      const sortKey =
        action === "mem-hotspots" && detailHasMemory()
          ? d.rule_id === "mem.excessive_growth"
            ? "net_memory_bytes"
            : "growth_memory_bytes"
          : "observed_self_ns";
      applyHotspotSortHeader(sortKey);
      state.highlightedHotspotSymbolIds = new Set(relSymbols);
      state.dirtyTabs.hotspots = true;
      activateTab("hotspots");
      const firstRow = els.hotspotsBody.querySelector("tr.row-highlight");
      if (firstRow) firstRow.scrollIntoView({ block: "center" });
      return;
    }

    if ((action === "mem-flame" || action === "mem-flame-released") && detailHasMemory()) {
      const targetMetric = action === "mem-flame-released" ? "mem_released" : "mem_growth";
      setViewMode("flame");
      setFlameMetric(targetMetric);
      state.dirtyTabs.flame = true;
      activateTab("flame");
      if (relSymbols.length > 0) {
        const sym = state.detail.symbols[String(relSymbols[0])];
        if (sym) {
          els.flameSearch.value = sym.name;
          state.searchQuery = sym.name;
          state.searchExactTarget = { name: sym.name, filename: sym.filename || "" };
          recomputeFlameSearch();
          renderFlameGraph();
          if (state.searchMatches.length > 0) {
            jumpToSearchMatch(1);
          }
          return;
        }
      }
      els.flameSearch.value = "";
      state.searchQuery = "";
      state.searchExactTarget = null;
      recomputeFlameSearch();
      resetZoom(false);
    }
  }

  // ---- UI Event Listeners ----

  els.btnToggleSidebar.addEventListener("click", toggleSidebar);
  els.btnPauseLive.addEventListener("click", toggleLivePause);
  if (els.btnToggleTrends) {
    els.btnToggleTrends.addEventListener("click", toggleTrends);
  }
  if (els.btnTrendsBack) {
    els.btnTrendsBack.addEventListener("click", () => closeTrends(true));
  }
  if (els.btnTrendsRefresh) {
    els.btnTrendsRefresh.addEventListener("click", () => {
      loadTrends();
      showToast("Refreshed trends");
    });
  }
  if (els.btnClearTrendsEp) {
    els.btnClearTrendsEp.addEventListener("click", () => {
      state.trendsEndpoint = "";
      loadTrends();
    });
  }
  if (els.trendsWindowGroup) {
    els.trendsWindowGroup.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-trends-window]");
      if (!btn) return;
      const win = btn.dataset.trendsWindow;
      if (!win || win === state.trendsWindow) return;
      state.trendsWindow = win;
      savePrefs({ trendsWindow: win });
      loadTrends();
    });
  }
  if (els.trendsOffenderTabs) {
    els.trendsOffenderTabs.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-offender-tab]");
      if (!btn) return;
      state.trendsOffenderTab = btn.dataset.offenderTab || "sql";
      renderTrends();
    });
  }
  if (els.trendsTraceMode) {
    els.trendsTraceMode.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-trends-traces]");
      if (!btn) return;
      state.trendsTraceMode = btn.dataset.trendsTraces || "slowest";
      renderTrends();
    });
  }
  if (els.trendsView) {
    els.trendsView.addEventListener("click", (e) => {
      const sortTh = e.target.closest("th[data-trends-sort]");
      if (sortTh) {
        const nextSort = sortTh.dataset.trendsSort;
        if (nextSort && nextSort !== state.trendsSort) {
          state.trendsSort = nextSort;
          loadTrends();
        }
        return;
      }
      const cmpBtn = e.target.closest("[data-trends-cmp-base]");
      if (cmpBtn) {
        e.stopPropagation();
        comparePairFromTrends(
          Number(cmpBtn.dataset.trendsCmpBase),
          Number(cmpBtn.dataset.trendsCmpTarget)
        );
        return;
      }
      const inspectEl = e.target.closest("[data-trends-inspect]");
      if (inspectEl) {
        e.stopPropagation();
        inspectTraceFromTrends(
          Number(inspectEl.dataset.trendsInspect),
          inspectEl.dataset.trendsTab || null
        );
        return;
      }
      const epRow = e.target.closest("tr[data-trends-ep]");
      if (epRow) {
        const ep = epRow.dataset.trendsEp || "";
        state.trendsEndpoint = state.trendsEndpoint === ep ? "" : ep;
        loadTrends();
      }
    });
  }
  if (els.trendsChart) {
    els.trendsChart.addEventListener("mousemove", (e) => {
      const geo = state.trendsChartGeo;
      if (!geo || !geo.buckets || geo.buckets.length === 0) return;
      const rect = els.trendsChart.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const idx = Math.floor((mx - geo.padL) / geo.stepW);
      if (idx < 0 || idx >= geo.buckets.length) {
        if (state.trendsHoverBucket !== -1) {
          state.trendsHoverBucket = -1;
          renderTrendsChart();
        }
        els.trendsChartTooltip.classList.add("hidden");
        return;
      }
      if (state.trendsHoverBucket !== idx) {
        state.trendsHoverBucket = idx;
        renderTrendsChart();
      }
      const b = geo.buckets[idx];
      const spanSec = Math.max(
        1,
        (geo.buckets[geo.buckets.length - 1].bucket_end || 0) - (geo.buckets[0].bucket_start || 0)
      );
      const stepSec = Math.max(1, (b.bucket_end || 0) - (b.bucket_start || 0));
      const timeRange = `${fmtBucketTime(b.bucket_start, spanSec, stepSec)} – ${fmtBucketTime(b.bucket_end, spanSec, stepSec)}`;
      const lines = [
        `<strong>${esc(timeRange)}</strong>`,
        `Requests: <strong>${b.count}</strong>${b.error_count ? ` · <span class="delta-worse">${b.error_count} err</span>` : ""}${b.n_plus_one_count ? ` · <span class="delta-worse">${b.n_plus_one_count} N+1</span>` : ""}`,
      ];
      if (b.count > 0) {
        lines.push(`p50: <strong>${fmtDur(b.p50_ns)}</strong> · p95: <strong>${fmtDur(b.p95_ns)}</strong> · avg: ${fmtDur(b.avg_ns)}`);
        const parts = [];
        if (b.avg_query_ns > 0) parts.push(`SQL ${fmtDur(b.avg_query_ns)}`);
        if (b.avg_http_ns > 0) parts.push(`HTTP ${fmtDur(b.avg_http_ns)}`);
        if (b.avg_redis_ns > 0) parts.push(`Redis ${fmtDur(b.avg_redis_ns)}`);
        if (parts.length > 0) lines.push(`<span class="muted">Avg I/O: ${parts.join(" · ")}</span>`);
      }
      els.trendsChartTooltip.innerHTML = lines.join("<br>");
      els.trendsChartTooltip.style.left = `${Math.min(window.innerWidth - 320, e.clientX + 14)}px`;
      els.trendsChartTooltip.style.top = `${Math.min(window.innerHeight - 130, e.clientY + 14)}px`;
      els.trendsChartTooltip.classList.remove("hidden");
    });
    els.trendsChart.addEventListener("mouseleave", () => {
      state.trendsHoverBucket = -1;
      els.trendsChartTooltip.classList.add("hidden");
      renderTrendsChart();
    });
  }

  // Sidebar drag resize
  els.sidebarResizer.addEventListener("mousedown", (e) => {
    if (e.button !== 0 || state.sidebarCollapsed) return;
    e.preventDefault();
    state.sidebarDrag = {
      startX: e.clientX,
      origW: state.sidebarWidth,
    };
    els.sidebarResizer.classList.add("resizing");
    document.body.style.cursor = "col-resize";
  });

  els.sidebarResizer.addEventListener("dblclick", () => {
    state.sidebarWidth = DEFAULT_SIDEBAR_W;
    applySidebarState();
    savePrefs({ sidebarWidth: state.sidebarWidth });
    if (state.detail) {
      state.minimapCacheKey = "";
      state.dirtyTabs.flame = true;
      renderActiveTab();
    }
  });

  // Quick filter chips
  els.quickFilters.addEventListener("click", (e) => {
    const btn = e.target.closest(".chip[data-qfilter]");
    if (!btn) return;
    const prev = state.quickFilter;
    state.quickFilter = btn.dataset.qfilter;
    renderTraceList();
    if (
      (prev === "pinned" || state.quickFilter === "pinned" ||
       prev === "triggered" || state.quickFilter === "triggered" ||
       prev === "errors" || state.quickFilter === "errors" ||
       prev === "redis" || state.quickFilter === "redis") &&
      !state.livePaused
    ) {
      fetchTraces(false, false);
    }
  });

  // Pin / Unpin Baseline
  els.btnPinBaseline.addEventListener("click", () => {
    if (!state.detail) return;
    cancelBaselineHydration();
    if (state.baseline && state.baseline.id === state.detail.summary.id) {
      state.baseline = null;
      showToast("Baseline cleared");
    } else {
      state.baseline = makeBaselineSnapshot(state.detail);
      showToast(`Pinned #${state.baseline.id} as baseline`);
    }
    state.compareData = null;
    state.dirtyTabs.compare = true;
    renderTraceList();
    renderDetail();
  });

  els.btnUnpinBaseline.addEventListener("click", () => {
    cancelBaselineHydration();
    state.baseline = null;
    state.compareData = null;
    state.dirtyTabs.compare = true;
    showToast("Baseline cleared");
    renderTraceList();
    renderDetail();
  });

  // Compare tab delegated events
  els.compareRoot.addEventListener("change", (e) => {
    const sel = e.target.closest("select[data-compare-pick-base]");
    if (!sel) return;
    const baseId = Number(sel.value);
    if (!baseId) return;
    const found = state.traces.find((t) => t.id === baseId);
    if (found) {
      cancelBaselineHydration();
      state.baseline = makeBaselineFromSummary(found);
      state.compareData = null;
      state.dirtyTabs.compare = true;
      renderTraceList();
      renderDetail();
      if (!state.baseline.mem_loaded || !state.baseline.err_loaded || !state.baseline.redis_loaded) {
        hydrateBaselineMemory(baseId);
      }
    }
  });

  els.compareRoot.addEventListener("click", (e) => {
    const retryBtn = e.target.closest("[data-cmp-retry]");
    if (retryBtn) {
      loadAndRenderCompare();
      return;
    }

    const swapBtn = e.target.closest("[data-cmp-swap]");
    if (swapBtn && state.detail && state.baseline) {
      const oldBaseId = state.baseline.id;
      cancelBaselineHydration();
      state.baseline = makeBaselineSnapshot(state.detail);
      state.compareData = null;
      state.dirtyTabs.compare = true;
      selectTrace(oldBaseId);
      return;
    }

    const chip = e.target.closest("[data-cmp-filter]");
    if (chip) {
      state.compareFnFilter = chip.dataset.cmpFilter;
      renderCompare();
      return;
    }

    const th = e.target.closest("th[data-cmp-sort]");
    if (th) {
      const key = th.dataset.cmpSort;
      if (state.compareSortKey === key) {
        state.compareSortDesc = !state.compareSortDesc;
      } else {
        state.compareSortKey = key;
        state.compareSortDesc = true;
      }
      renderCompare();
      return;
    }

    const insChip = e.target.closest("[data-cmp-ins-filter]");
    if (insChip) {
      state.compareInsightFilter = insChip.dataset.cmpInsFilter || "all";
      renderCompare();
      return;
    }

    const insJump = e.target.closest("[data-cmp-ins-jump]");
    if (insJump && state.compareData && state.compareData.insights && state.detail) {
      const item = (state.compareData.insights.items || [])[Number(insJump.dataset.cmpInsJump)];
      if (item && item.in_target) {
        const syntheticDiag = {
          rule_id: item.rule_id,
          category: item.category,
          related_nodes: item.target_related_nodes || [],
          related_queries: item.target_related_queries || [],
          related_http: item.target_related_http || [],
          related_redis: item.target_related_redis || [],
          related_symbols: item.target_related_symbols || [],
          related_errors: item.target_related_errors || [],
        };
        const { relNodes, relQueries, relHttp, relRedis, relSymbols, relErrors } =
          validRelatedForDiagnostic(syntheticDiag);
        if (item.category === "errors") {
          state.highlightedErrorIndices = new Set(relErrors);
          state.dirtyTabs.errors = true;
          activateTab("errors");
          const r = els.errListBody && els.errListBody.querySelector("tr.row-highlight");
          if (r) r.scrollIntoView({ block: "center" });
        } else if (item.category === "redis") {
          state.redisFilter = "all";
          state.highlightedRedisIndices = new Set(relRedis);
          state.dirtyTabs.redis = true;
          activateTab("redis");
          const r = els.redisListBody && els.redisListBody.querySelector("tr.row-highlight");
          if (r) r.scrollIntoView({ block: "center" });
        } else if (item.category === "database") {
          if (relQueries.length > 0) {
            state.highlightedQueryIndices = new Set(relQueries);
            state.dirtyTabs.database = true;
            activateTab("database");
            const r = els.dbQueriesBody.querySelector("tr.row-highlight");
            if (r) r.scrollIntoView({ block: "center" });
          } else {
            activateTab("database");
          }
        } else if (item.category === "network") {
          if (relHttp.length > 0) {
            state.highlightedHttpIndices = new Set(relHttp);
            state.dirtyTabs.network = true;
            activateTab("network");
            const r = els.netWaterfallBody.querySelector("tr.row-highlight");
            if (r) r.scrollIntoView({ block: "center" });
          } else {
            activateTab("network");
          }
        } else if (item.category === "memory" && detailHasMemory()) {
          setViewMode("flame");
          setFlameMetric("mem_growth");
          state.dirtyTabs.flame = true;
          activateTab("flame");
          if (relSymbols.length > 0) {
            const sym = state.detail.symbols[String(relSymbols[0])];
            if (sym) {
              els.flameSearch.value = sym.name;
              state.searchQuery = sym.name;
              state.searchExactTarget = { name: sym.name, filename: sym.filename || "" };
              recomputeFlameSearch();
              renderFlameGraph();
              if (state.searchMatches.length > 0) jumpToSearchMatch(1);
            }
          } else {
            els.flameSearch.value = "";
            state.searchQuery = "";
            state.searchExactTarget = null;
            recomputeFlameSearch();
            resetZoom(false);
          }
        } else if (relNodes.length > 0) {
          const bestId = pickBestNodeId(relNodes, syntheticDiag);
          const n = state.nodesById.get(bestId);
          if (n) {
            if (state.viewMode !== "timeline") setViewMode("timeline");
            state.selectedSpan = { type: "php", nodeId: bestId };
            state.rangeSelect = null;
            state.dirtyTabs.flame = true;
            activateTab("flame");
            const dur = Math.max(1, n.end_ns - n.start_ns);
            const pad = Math.max(dur * 0.2, 10_000);
            renderSpanInspector();
            zoomToSelectedSpan(Math.max(0, n.start_ns - pad), Math.min(activeTotalDurNs(), n.end_ns + pad));
          }
        } else if (relSymbols.length > 0) {
          const sym = state.detail.symbols[String(relSymbols[0])];
          if (sym) jumpToSymbolInTimeline(sym.name, sym.filename || "");
        }
      }
      return;
    }

    const fnRow = e.target.closest("tr[data-cmp-fn]");
    if (fnRow && state.detail) {
      jumpToSymbolInTimeline(fnRow.dataset.cmpFn, fnRow.dataset.cmpFile || "");
    }
  });

  els.compareRoot.addEventListener("input", (e) => {
    const inp = e.target.closest("input[data-cmp-search]");
    if (!inp) return;
    state.compareFnSearch = inp.value;
    const pos = inp.selectionStart;
    renderCompare();
    const nextInp = els.compareRoot.querySelector("input[data-cmp-search]");
    if (nextInp) {
      nextInp.focus();
      if (pos !== null) nextInp.setSelectionRange(pos, pos);
    }
  });

  els.traceList.addEventListener("click", (e) => {
    const pinBtn = e.target.closest("[data-pin-id]");
    if (pinBtn) {
      e.stopPropagation();
      const id = Number(pinBtn.dataset.pinId);
      const isPinned = pinBtn.dataset.pinned === "1";
      togglePinTrace(id, !isPinned);
      return;
    }
    const item = e.target.closest(".trace-item");
    if (!item) return;
    if (state.trendsOpen) closeTrends(false);
    selectTrace(Number(item.dataset.id));
  });

  if (els.btnPinTrace) {
    els.btnPinTrace.addEventListener("click", () => {
      if (!state.detail || !state.detail.summary) return;
      togglePinTrace(state.detail.summary.id, !Boolean(state.detail.summary.pinned));
    });
  }

  if (els.btnStorageClean) {
    els.btnStorageClean.addEventListener("click", () => {
      triggerStorageCleanup();
    });
  }

  let filterTimer = null;
  els.filterUri.addEventListener("input", () => {
    clearTimeout(filterTimer);
    if (state.livePaused) {
      // While paused, filter the frozen sidebar snapshot client-side so pending traces stay paused.
      renderTraceList();
      return;
    }
    filterTimer = setTimeout(() => fetchTraces(false), 160);
  });

  els.btnRefresh.addEventListener("click", () => {
    fetchTraces(true);
    fetchStorage();
    if (state.trendsOpen) {
      loadTrends();
    }
    if (state.activeTab === "compare" && state.compareError) {
      loadAndRenderCompare();
    }
    if (state.activeTab === "insights" && state.diagnosisError && state.detail) {
      loadDiagnosis(state.detail.summary.id);
    }
    if (state.detail?.summary?.trace_id) loadDistributed(state.detail.summary.trace_id);
    showToast("Refreshed traces");
  });

  els.insightsRoot.addEventListener("click", (e) => {
    const retryBtn = e.target.closest("[data-insights-retry]");
    if (retryBtn && state.detail) {
      loadDiagnosis(state.detail.summary.id);
      return;
    }
    const copyBtn = e.target.closest("[data-insights-copy-json]");
    if (copyBtn && state.diagnosisData) {
      copyText(JSON.stringify(state.diagnosisData, null, 2), "Copied diagnosis JSON");
      return;
    }
    const catBtn = e.target.closest("[data-ins-cat]");
    if (catBtn) {
      state.insightsCategoryFilter = catBtn.dataset.insCat || "all";
      resetEmptyInsightIntersection("category");
      renderInsights();
      return;
    }
    const sevBtn = e.target.closest("[data-ins-sev]");
    if (sevBtn) {
      state.insightsSeverityFilter = sevBtn.dataset.insSev || "all";
      resetEmptyInsightIntersection("severity");
      renderInsights();
      return;
    }
    const actionBtn = e.target.closest("[data-ins-action]");
    if (actionBtn) {
      handleInsightNavigation(actionBtn.dataset.insAction, Number(actionBtn.dataset.insIdx));
    }
  });

  els.btnClear.addEventListener("click", async (e) => {
    const includePinned = Boolean(e.shiftKey);
    let clearRes = null;
    try {
      const url = includePinned ? "/api/traces?include_pinned=1" : "/api/traces";
      const resp = await fetch(url, { method: "DELETE" });
      if (!resp.ok) {
        showToast(`Failed to clear traces (HTTP ${resp.status})`);
        return;
      }
      clearRes = await resp.json();
    } catch (_) {
      showToast("Failed to clear traces (network error)");
      return;
    }

    const remaining = Number(clearRes && clearRes.remaining_traces) || 0;
    if (remaining > 0 && !includePinned) {
      state.pendingLiveTraces = [];
      state.liveNeedsResync = false;
      updatePauseButton();
      // A filter or LIMIT can hide a pinned baseline. Verify by ID on refresh.
      await fetchTraces(true, true);
      await fetchStorage();
      if (state.trendsOpen) loadTrends();
      showToast(
        `Cleared unpinned traces (kept ${remaining} pinned) — Shift+Click Clear to delete all`
      );
      return;
    }

    // Invalidate any in-flight GET /api/traces, detail, or compare requests so stale JSON cannot repopulate.
    if (state.listAbort) {
      state.listAbort.abort();
      state.listAbort = null;
    }
    if (state.activeAbort) {
      state.activeAbort.abort();
      state.activeAbort = null;
    }
    if (state.compareAbort) {
      state.compareAbort.abort();
      state.compareAbort = null;
    }
    if (state.diagnosisAbort) {
      state.diagnosisAbort.abort();
      state.diagnosisAbort = null;
    }
    cancelBaselineHydration();
    ++state.listSeq;
    ++state.requestSeq;
    ++state.compareSeq;
    ++state.diagnosisSeq;

    state.traces = [];
    state.pendingLiveTraces = [];
    state.baseline = null;
    state.compareData = null;
    state.compareError = "";
    state.compareLoading = false;
    state.diagnosisData = null;
    state.diagnosisError = "";
    state.diagnosisLoading = false;
    state.insightsCategoryFilter = "all";
    state.insightsSeverityFilter = "all";
    state.compareInsightFilter = "all";
    state.redisFilter = "all";
    state.highlightedQueryIndices.clear();
    state.highlightedHttpIndices.clear();
    state.highlightedHotspotSymbolIds.clear();
    state.highlightedErrorIndices.clear();
    state.highlightedRedisIndices.clear();
    updatePauseButton();
    state.selectedId = null;
    state.detail = null;
    updateInsightsBadge();
    state.nodesById.clear();
    state.parentById.clear();
    state.aggLayouts = emptyAggLayouts();
    state.symbolMemBreakdown.clear();
    state.visibleTreeRows = [];
    applyViewModeUI();
    els.emptyState.innerHTML =
      '<p>Select a request on the left or execute a PHP request with <code>inspector.enabled=1</code>.</p>' +
      '<p class="muted hint-line">Press <kbd>?</kbd> for shortcuts · <kbd>B</kbd> to toggle sidebar.</p>';
    renderTraceList();
    renderDetail();
    fetchStorage();
    if (state.trendsOpen) {
      state.trendsEndpoint = "";
      loadTrends();
    }
    showToast("Cleared all traces");
  });

  els.btnShortcuts.addEventListener("click", () => {
    els.shortcutsModal.classList.toggle("hidden");
  });
  els.btnCloseShortcuts.addEventListener("click", () => {
    els.shortcutsModal.classList.add("hidden");
  });
  els.shortcutsModal.addEventListener("click", (e) => {
    if (e.target === els.shortcutsModal) {
      els.shortcutsModal.classList.add("hidden");
    }
  });

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      activateTab(btn.dataset.tab);
    });
  });

  // View mode toggle (Timeline <-> Aggregated Flame) & Flame metric switcher
  els.btnModeTimeline.addEventListener("click", () => setViewMode("timeline"));
  els.btnModeFlame.addEventListener("click", () => setViewMode("flame"));
  els.btnMetricTime.addEventListener("click", () => setFlameMetric("time"));
  els.btnMetricGrowth.addEventListener("click", () => setFlameMetric("mem_growth"));
  els.btnMetricReleased.addEventListener("click", () => setFlameMetric("mem_released"));

  // Flame search & color mode
  els.flameSearch.addEventListener("input", () => {
    state.searchQuery = els.flameSearch.value;
    state.searchExactTarget = null;
    recomputeFlameSearch();
    if (state.activeTab === "flame") {
      renderFlameGraph();
    } else {
      state.dirtyTabs.flame = true;
    }
  });

  els.flameSearch.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      e.stopPropagation();
      jumpToSearchMatch(e.shiftKey ? -1 : 1);
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      if (els.flameSearch.value) {
        els.flameSearch.value = "";
        state.searchQuery = "";
        state.searchExactTarget = null;
        recomputeFlameSearch();
        renderFlameGraph();
      }
      els.flameSearch.blur();
    }
  });

  els.btnMatchPrev.addEventListener("click", () => jumpToSearchMatch(-1));
  els.btnMatchNext.addEventListener("click", () => jumpToSearchMatch(1));

  els.flameColorMode.addEventListener("change", () => {
    state.colorMode = els.flameColorMode.value;
    savePrefs({ colorMode: state.colorMode });
    state.minimapCacheKey = "";
    renderFlameGraph();
  });

  els.btnResetZoom.addEventListener("click", () => resetZoom(true));

  // Span Inspector actions & breadcrumb clicks
  els.spanInspector.addEventListener("click", (e) => {
    const crumbNode = e.target.closest("[data-crumb-node]");
    if (crumbNode && state.detail) {
      const nodeId = Number(crumbNode.dataset.crumbNode);
      if (state.nodesById.has(nodeId)) {
        state.selectedSpan = { type: "php", nodeId };
        state.rangeSelect = null;
        renderSpanInspector();
        focusSelectedOrRange();
      }
      return;
    }

    const crumbAgg = e.target.closest("[data-crumb-agg]");
    if (crumbAgg && state.detail) {
      const aggId = Number(crumbAgg.dataset.crumbAgg);
      if (activeAggLayout().byId.has(aggId)) {
        state.selectedSpan = { type: "agg", aggId };
        state.rangeSelect = null;
        renderSpanInspector();
        focusSelectedOrRange();
      }
      return;
    }

    const btn = e.target.closest("[data-insp-act]");
    if (!btn || !state.detail) return;
    const act = btn.dataset.inspAct;
    if (act === "zoom" || act === "zoom-range") {
      focusSelectedOrRange();
    } else if (act === "close") {
      state.rangeSelect = null;
      state.selectedSpan = null;
      renderFlameGraph();
      renderSpanInspector();
    } else if (act === "jump-tree" && state.selectedSpan && state.selectedSpan.type === "php") {
      revealNodeInCallTree(state.selectedSpan.nodeId);
    } else if (act === "jump-db") {
      activateTab("database");
    } else if (act === "jump-net") {
      activateTab("network");
    } else if (act === "jump-redis") {
      activateTab("redis");
    } else if (act === "jump-errors") {
      activateTab("errors");
    } else if (act === "copy-err-stack" && state.selectedSpan && state.selectedSpan.type === "err") {
      const er = (state.detail.errors || [])[state.selectedSpan.errIdx];
      if (er) {
        copyText(`${er.type}: ${er.message}\n${er.stack_trace || ""}`, "Copied stack trace");
      }
    } else if (act === "find-in-timeline" && state.selectedSpan && state.selectedSpan.type === "agg") {
      const a = activeAggLayout().byId.get(state.selectedSpan.aggId);
      const sym = a && state.detail.symbols[String(a.symbol_id)];
      if (sym) {
        jumpToSymbolInTimeline(sym.name, sym.filename || "");
      }
    } else if (act === "copy-loc") {
      let sym = null;
      if (state.selectedSpan && state.selectedSpan.type === "php") {
        const n = state.nodesById.get(state.selectedSpan.nodeId);
        sym = n && state.detail.symbols[String(n.symbol_id)];
      } else if (state.selectedSpan && state.selectedSpan.type === "agg") {
        const a = activeAggLayout().byId.get(state.selectedSpan.aggId);
        sym = a && state.detail.symbols[String(a.symbol_id)];
      }
      if (sym && sym.filename) {
        copyText(`${sym.filename}:${sym.line}`, "Copied file:line");
      }
    } else if (act === "copy-sql" && state.selectedSpan && state.selectedSpan.type === "sql") {
      const q = (state.detail.queries || [])[state.selectedSpan.queryIdx];
      if (q) copyText(q.sql, "Copied SQL query");
    }
  });

  // Database tab interactions
  els.dbAlerts.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-copy-group]");
    if (!btn || !state.detail) return;
    const alerts = (state.detail.query_groups || []).filter(
      (g) => g.is_n_plus_one || g.is_duplicate || g.error_count > 0
    );
    const g = alerts[Number(btn.dataset.copyGroup)];
    if (g) copyText(g.sample_sql || g.fingerprint, "Copied SQL");
  });

  els.dbQueriesBody.addEventListener("click", (e) => {
    const copyBtn = e.target.closest("[data-copy-sql]");
    if (copyBtn && state.detail && state.detail.queries) {
      e.stopPropagation();
      const q = state.detail.queries[Number(copyBtn.dataset.copySql)];
      if (q) copyText(q.sql, "Copied SQL query");
      return;
    }

    const row = e.target.closest("tr[data-query-idx]");
    if (!row || !state.detail || !state.detail.queries) return;
    const idx = Number(row.dataset.queryIdx);
    const q = state.detail.queries[idx];
    if (!q) return;

    if (state.viewMode !== "timeline") {
      setViewMode("timeline");
    }
    const qDur = Math.max(1, q.duration_ns);
    const qEnd = q.start_ns + qDur;
    const totalDur = activeTotalDurNs();
    const pad = Math.max(qDur * 2, 20_000);

    state.selectedSpan = { type: "sql", queryIdx: idx };
    state.rangeSelect = null;
    state.dirtyTabs.flame = true;
    activateTab("flame");
    renderSpanInspector();
    zoomToSelectedSpan(Math.max(0, q.start_ns - pad), Math.min(totalDur, qEnd + pad));
  });

  // Network tab interactions (click group or waterfall row to jump & zoom on Timeline)
  function normalizeHttpPathClient(p) {
    if (!p) return "/";
    return p
      .split("/")
      .map((seg) => {
        if (/^\d+$/.test(seg)) return "{id}";
        if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return "{uuid}";
        return seg;
      })
      .join("/");
  }

  els.netGroupsBody.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-http-group-idx]");
    if (!row || !state.detail || !state.detail.http_groups) return;
    const g = state.detail.http_groups[Number(row.dataset.httpGroupIdx)];
    if (!g) return;
    const reqs = state.detail.http_requests || [];
    let firstIdx = -1;
    let minStart = Infinity;
    let maxEnd = 0;
    for (let i = 0; i < reqs.length; i++) {
      const h = reqs[i];
      if (
        h.method === g.method &&
        h.host === g.host &&
        normalizeHttpPathClient(h.path) === g.endpoint &&
        (h.origin_file || "") === (g.origin_file || "") &&
        (h.origin_line || 0) === (g.origin_line || 0) &&
        (h.origin_func || "") === (g.origin_func || "")
      ) {
        if (firstIdx === -1) firstIdx = i;
        if (h.start_ns < minStart) minStart = h.start_ns;
        const end = h.start_ns + Math.max(1, h.duration_ns);
        if (end > maxEnd) maxEnd = end;
      }
    }
    if (firstIdx === -1) return;
    if (state.viewMode !== "timeline") {
      setViewMode("timeline");
    }
    const span = Math.max(1, maxEnd - minStart);
    const pad = Math.max(span * 0.15, 20_000);
    const totalDur = activeTotalDurNs();
    state.selectedSpan = { type: "http", httpIdx: firstIdx };
    state.rangeSelect = null;
    state.dirtyTabs.flame = true;
    activateTab("flame");
    renderSpanInspector();
    zoomToSelectedSpan(Math.max(0, minStart - pad), Math.min(totalDur, maxEnd + pad));
  });

  els.netWaterfallBody.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-http-idx]");
    if (!row || !state.detail || !state.detail.http_requests) return;
    const idx = Number(row.dataset.httpIdx);
    const h = state.detail.http_requests[idx];
    if (!h) return;

    if (state.viewMode !== "timeline") {
      setViewMode("timeline");
    }
    const hDur = Math.max(1, h.duration_ns);
    const hEnd = h.start_ns + hDur;
    const totalDur = activeTotalDurNs();
    const pad = Math.max(hDur * 0.5, 20_000);

    state.selectedSpan = { type: "http", httpIdx: idx };
    state.rangeSelect = null;
    state.dirtyTabs.flame = true;
    activateTab("flame");
    renderSpanInspector();
    zoomToSelectedSpan(Math.max(0, h.start_ns - pad), Math.min(totalDur, hEnd + pad));
  });

  if (els.errListBody) {
    els.errListBody.addEventListener("click", (e) => {
      const copyBtn = e.target.closest("[data-copy-err]");
      if (copyBtn && state.detail && state.detail.errors) {
        e.stopPropagation();
        const er = state.detail.errors[Number(copyBtn.dataset.copyErr)];
        if (er) {
          copyText(`${er.type}: ${er.message}\n${er.stack_trace || ""}`, "Copied stack trace");
        }
        return;
      }
      if (e.target.closest("details") || e.target.closest("summary")) return;
      const row = e.target.closest("tr[data-err-idx]");
      if (!row || !state.detail || !state.detail.errors) return;
      const idx = Number(row.dataset.errIdx);
      const er = state.detail.errors[idx];
      if (!er) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const totalDur = activeTotalDurNs();
      const pad = Math.max(totalDur * 0.06, 50_000);
      state.selectedSpan = { type: "err", errIdx: idx };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(
        Math.max(0, er.timestamp_ns - pad),
        Math.min(totalDur, er.timestamp_ns + pad)
      );
    });
  }

  // Redis tab interactions
  if (els.redisFilterChips) {
    els.redisFilterChips.addEventListener("click", (e) => {
      const chip = e.target.closest(".chip[data-redis-filter]");
      if (!chip) return;
      state.redisFilter = chip.dataset.redisFilter || "all";
      renderRedis();
    });
  }

  if (els.redisGroupsBody) {
    els.redisGroupsBody.addEventListener("click", (e) => {
      const row = e.target.closest("tr[data-redis-group-idx]");
      if (!row || !state.detail || !state.detail.redis_groups) return;
      const g = state.detail.redis_groups[Number(row.dataset.redisGroupIdx)];
      if (!g || !g.redis_indices || g.redis_indices.length === 0) return;
      const cmds = state.detail.redis_commands || [];
      let minStart = Infinity;
      let maxEnd = 0;
      let firstIdx = -1;
      for (const idx of g.redis_indices) {
        const rc = cmds[idx];
        if (!rc) continue;
        if (firstIdx === -1) firstIdx = idx;
        if (rc.start_ns < minStart) minStart = rc.start_ns;
        const end = rc.start_ns + Math.max(1, rc.duration_ns);
        if (end > maxEnd) maxEnd = end;
      }
      if (firstIdx === -1) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const span = Math.max(1, maxEnd - minStart);
      const pad = Math.max(span * 0.2, 20_000);
      state.selectedSpan = { type: "redis", redisIdx: firstIdx };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(Math.max(0, minStart - pad), Math.min(activeTotalDurNs(), maxEnd + pad));
    });
  }

  if (els.redisListBody) {
    els.redisListBody.addEventListener("click", (e) => {
      const row = e.target.closest("tr[data-redis-idx]");
      if (!row || !state.detail || !state.detail.redis_commands) return;
      const idx = Number(row.dataset.redisIdx);
      const rc = state.detail.redis_commands[idx];
      if (!rc) return;
      if (state.viewMode !== "timeline") setViewMode("timeline");
      const dur = Math.max(1, rc.duration_ns);
      const pad = Math.max(dur * 2, 20_000);
      state.selectedSpan = { type: "redis", redisIdx: idx };
      state.rangeSelect = null;
      state.dirtyTabs.flame = true;
      activateTab("flame");
      renderSpanInspector();
      zoomToSelectedSpan(
        Math.max(0, rc.start_ns - pad),
        Math.min(activeTotalDurNs(), rc.start_ns + dur + pad)
      );
    });
  }

  // Hotspots tab interactions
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

  els.hotspotsBody.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-hotspot-name]");
    if (!row || !state.detail) return;
    jumpToSymbolInTimeline(row.dataset.hotspotName, row.dataset.hotspotFile || "");
  });

  // Call Tree interactions
  els.treeViewport.addEventListener("scroll", () => {
    if (state.activeTab === "tree") {
      renderTreeViewport();
    }
  });

  els.treeRows.addEventListener("click", (e) => {
    const toggle = e.target.closest("[data-toggle-id]");
    if (toggle) {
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
      return;
    }

    const row = e.target.closest("[data-tree-node-id]");
    if (!row || !state.detail) return;
    const nodeId = Number(row.dataset.treeNodeId);
    const n = state.nodesById.get(nodeId);
    if (!n) return;

    if (state.viewMode !== "timeline") {
      setViewMode("timeline");
    }
    state.selectedSpan = { type: "php", nodeId };
    state.rangeSelect = null;
    state.dirtyTabs.flame = true;
    activateTab("flame");
    const dur = Math.max(1, n.end_ns - n.start_ns);
    const pad = Math.max(dur * 0.25, 10_000);
    renderSpanInspector();
    zoomToSelectedSpan(Math.max(0, n.start_ns - pad), Math.min(activeTotalDurNs(), n.end_ns + pad));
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
    state.highlightedTreeNodeId = null;
    rebuildVisibleTreeRows();
    els.treeViewport.scrollTop = 0;
    renderTreeViewport();
  });

  // ---- Flame Canvas Mouse, Wheel (Wheel=zoom, Shift+Wheel=pan, Alt+Wheel=scroll Y), 2D Pan & Shift+Drag Range ----

  els.canvas.addEventListener(
    "wheel",
    (e) => {
      if (!state.detail) return;
      e.preventDefault();

      const bounds = els.canvas.getBoundingClientRect();
      const plotW = Math.max(1, bounds.width - FLAME_PAD_X * 2);

      // Alt + Wheel scrolls vertically inside tall flame graphs.
      if (e.altKey) {
        const delta = Math.abs(e.deltaY) >= Math.abs(e.deltaX) ? e.deltaY : e.deltaX;
        els.flameWrap.scrollTop += delta;
        return;
      }

      // Shift + Wheel pans horizontally along the timeline (handles Windows/Linux deltaX swap).
      if (e.shiftKey) {
        const delta = Math.abs(e.deltaY) >= Math.abs(e.deltaX) ? e.deltaY : e.deltaX;
        panByFraction((delta * 1.4) / plotW, false);
        return;
      }

      // Horizontal trackpad swipe pans horizontally.
      if (Math.abs(e.deltaX) > Math.abs(e.deltaY) && Math.abs(e.deltaX) > 0) {
        panByFraction(e.deltaX / plotW, false);
        return;
      }

      const mx = e.clientX - bounds.left;
      const frac = clamp((mx - FLAME_PAD_X) / plotW, 0, 1);
      const factor = Math.pow(1.0022, clamp(e.deltaY, -350, 350));
      zoomAroundFraction(frac, factor, false);
    },
    { passive: false }
  );

  els.canvas.addEventListener("mousedown", (e) => {
    if (e.button !== 0 || !state.detail) return;
    cancelZoomAnim();
    const bounds = els.canvas.getBoundingClientRect();
    const plotW = Math.max(1, bounds.width - FLAME_PAD_X * 2);
    const mx = e.clientX - bounds.left;
    const viewSpan = Math.max(1, state.zoomEndNs - state.zoomStartNs);
    const startTs = state.zoomStartNs + clamp((mx - FLAME_PAD_X) / plotW, 0, 1) * viewSpan;

    state.canvasDrag = {
      startClientX: e.clientX,
      startClientY: e.clientY,
      origStartNs: state.zoomStartNs,
      origEndNs: state.zoomEndNs,
      origScrollTop: els.flameWrap.scrollTop,
      rangeAnchorNs: startTs,
      isRange: e.shiftKey && state.viewMode === "timeline",
      moved: false,
    };
  });

  els.canvas.addEventListener("mousemove", (e) => {
    if (!state.detail || state.canvasDrag) return;
    const bounds = els.canvas.getBoundingClientRect();
    const mx = e.clientX - bounds.left;
    const my = e.clientY - bounds.top;
    const hit = findRectAt(mx, my);
    state.hoverX = mx;
    state.hoveredRect = hit;
    renderFlameOverlay();

    if (!hit) {
      els.tooltip.classList.add("hidden");
      return;
    }
    if (hit.agg) {
      const a = hit.agg;
      const s = hit.sym;
      const effMetric = effectiveFlameMetric();
      const pct = ((a.weight * 100) / activeTotalDurNs()).toFixed(1);
      const loc = s.filename ? `${s.filename}:${s.line}` : "(internal)";
      const hasMem = Boolean(state.detail.analysis && state.detail.analysis.has_memory);
      const memLines = hasMem
        ? `<br>net mem: <span class="${memSignClass(a.netMemSigned)}">${fmtSignedBytes(a.netMemSigned)}</span> · self mem: <span class="${memSignClass(a.selfMemSigned)}">${fmtSignedBytes(a.selfMemSigned)}</span> · avg: ${fmtSignedBytes(a.netMemSigned / Math.max(1, a.callCount))}/call` +
          `<br>subtree growth: <span class="${a.subtreeGrowth > 0 ? "mem-growth" : "delta-neutral"}">${fmtGrowthBytes(a.subtreeGrowth)}</span> · released: <span class="${a.subtreeReleased > 0 ? "mem-released" : "delta-neutral"}">${fmtReleasedBytes(a.subtreeReleased)}</span>`
        : '<br>memory: <span class="muted">N/A</span>';
      const headMetric =
        effMetric === "mem_growth"
          ? `growth: <span class="${a.weight > 0 ? "mem-growth" : "delta-neutral"}">${fmtGrowthBytes(a.weight)}</span> (${pct}%) · self growth: ${fmtGrowthBytes(a.selfWeight)}`
          : effMetric === "mem_released"
            ? `released: <span class="${a.weight > 0 ? "mem-released" : "delta-neutral"}">${fmtReleasedBytes(a.weight)}</span> (${pct}%) · self released: ${fmtReleasedBytes(a.selfWeight)}`
            : `total wall: ${fmtDur(a.totalWallNs)} (${pct}%) · self: ${fmtDur(a.totalSelfNs)}`;
      els.tooltip.innerHTML =
        `<strong>${esc(s.name)}</strong> <span class="badge badge-accent">×${a.callCount}</span>${a.unclosed ? ' <span class="badge badge-warn">partial</span>' : ""}<br>` +
        `<span class="muted">${esc(loc)}</span><br>` +
        `${headMetric}<br>` +
        `wall: ${fmtDur(a.totalWallNs)} · avg: ${fmtDur(a.totalWallNs / Math.max(1, a.callCount))}/call` +
        memLines;
    } else if (hit.query) {
      const q = hit.query;
      const loc = q.origin_file ? `${q.origin_file}:${q.origin_line}` : "(unknown origin)";
      const errBadge = q.error ? ' <span class="badge badge-err">error</span>' : "";
      els.tooltip.innerHTML =
        `<strong>${esc(sqlDriverLabel(q.driver))} (${esc(q.op)})</strong>${errBadge}<br>` +
        `<span class="muted">${esc(loc)}</span><br>` +
        `duration: ${fmtDur(q.duration_ns)} · start: ${fmtMs(q.start_ns)} ms<br>` +
        `${esc(q.sql.slice(0, 220))}`;
    } else if (hit.http) {
      const h = hit.http;
      const loc = h.origin_file ? `${h.origin_file}:${h.origin_line}` : "(unknown origin)";
      const statusBadge = renderHttpStatusHtml(h);
      const asyncBadge = h.async ? ' <span class="badge badge-accent">async</span>' : "";
      els.tooltip.innerHTML =
        `<strong>${esc(h.method)} ${esc(h.host)}${esc(h.path)}</strong> ${statusBadge}${asyncBadge}<br>` +
        `<span class="muted">${esc(loc)}</span><br>` +
        `DNS ${fmtDur(h.dns_ns)} · TCP ${fmtDur(h.connect_ns)} · TLS ${fmtDur(h.tls_ns)} · TTFB ${fmtDur(h.ttfb_ns)} · DL ${fmtDur(h.download_ns)}<br>` +
        `total: <strong>${fmtDur(h.duration_ns)}</strong> · &uarr;${fmtBytes(h.upload_bytes)} / &darr;${fmtBytes(h.download_bytes)}`;
    } else if (hit.redis) {
      const rc = hit.redis;
      const loc = rc.origin_file ? `${rc.origin_file}:${rc.origin_line}` : "(unknown origin)";
      els.tooltip.innerHTML =
        `<strong>${esc(rc.command)}${rc.key_pattern ? ` ${esc(rc.key_pattern)}` : ""}</strong> ${renderRedisStatusBadges(rc)}<br>` +
        `<span class="muted">${esc(rc.client || "redis")}${rc.host ? ` · ${esc(rc.host)} (db ${rc.db_index || 0})` : ""} · ${esc(loc)}</span><br>` +
        `duration: <strong>${fmtDur(rc.duration_ns)}</strong> · start: ${fmtMs(rc.start_ns)} ms`;
    } else if (hit.err) {
      const er = hit.err;
      const loc = er.origin_file ? `${er.origin_file}:${er.origin_line}` : er.file ? `${er.file}:${er.line}` : "";
      els.tooltip.innerHTML =
        `<strong>${esc(er.type)}</strong> ${errorSeverityBadgeHtml(er)}${er.uncaught ? ' <span class="badge badge-err">UNCAUGHT</span>' : ""}<br>` +
        (loc ? `<span class="muted">${esc(loc)}</span><br>` : "") +
        `time: ${fmtMs(er.timestamp_ns)} ms<br>` +
        `${esc((er.message || "").slice(0, 220))}`;
    } else {
      const n = hit.node;
      const s = hit.sym;
      const loc = s.filename ? `${s.filename}:${s.line}` : "(internal)";
      const hasMem = Boolean(state.detail.analysis && state.detail.analysis.has_memory);
      const memLine = hasMem
        ? `<br>net mem: <span class="${memSignClass(n.net_memory_bytes)}">${fmtSignedBytes(n.net_memory_bytes)}</span> · self mem: <span class="${memSignClass(n.self_memory_bytes)}">${fmtSignedBytes(n.self_memory_bytes)}</span>`
        : '<br>memory: <span class="muted">N/A</span>';
      els.tooltip.innerHTML =
        `<strong>${esc(s.name)}</strong>${n.unclosed ? ' <span class="badge badge-warn">partial</span>' : ""}<br>` +
        `<span class="muted">${esc(loc)}</span><br>` +
        `wall: ${fmtDur(n.wall_ns)} · active: ${fmtDur(n.active_ns)}<br>` +
        `self: ${fmtDur(n.observed_self_ns)} · susp: ${fmtDur(n.suspended_ns)}` +
        (n.unobserved_ns > 0 ? `<br>unobserved: ${fmtDur(n.unobserved_ns)}` : "") +
        memLine;
    }
    els.tooltip.style.left = `${Math.min(window.innerWidth - 380, e.clientX + 14)}px`;
    els.tooltip.style.top = `${Math.min(window.innerHeight - 140, e.clientY + 14)}px`;
    els.tooltip.classList.remove("hidden");
  });

  els.canvas.addEventListener("mouseleave", () => {
    state.hoverX = null;
    state.hoveredRect = null;
    els.tooltip.classList.add("hidden");
    renderFlameOverlay();
  });

  els.canvas.addEventListener("dblclick", (e) => {
    if (!state.detail) return;
    const bounds = els.canvas.getBoundingClientRect();
    const hit = findRectAt(e.clientX - bounds.left, e.clientY - bounds.top);
    if (!hit) {
      resetZoom(true);
      return;
    }
    state.rangeSelect = null;
    if (hit.agg) {
      state.selectedSpan = { type: "agg", aggId: hit.agg.id };
    } else if (hit.query) {
      state.selectedSpan = { type: "sql", queryIdx: hit.queryIdx };
    } else if (hit.http) {
      state.selectedSpan = { type: "http", httpIdx: hit.httpIdx };
    } else if (hit.redis) {
      state.selectedSpan = { type: "redis", redisIdx: hit.redisIdx };
    } else if (hit.err) {
      state.selectedSpan = { type: "err", errIdx: hit.errIdx };
    } else {
      state.selectedSpan = { type: "php", nodeId: hit.node.id };
    }
    renderSpanInspector();
    focusSelectedOrRange();
  });

  // ---- Minimap Mouse Drag (Pan / Resize / Brush) ----

  function minimapModeAt(mx, width) {
    const padX = FLAME_PAD_X;
    const plotW = Math.max(1, width - padX * 2);
    const total = activeTotalDurNs();
    const rawX0 = padX + clamp(state.zoomStartNs / total, 0, 1) * plotW;
    const rawX1 = padX + clamp(state.zoomEndNs / total, 0, 1) * plotW;
    const bw = Math.min(plotW, Math.max(10, rawX1 - rawX0));
    const rightEdge = Math.min(padX + plotW, rawX0 + bw);
    const leftEdge = rightEdge - bw;
    if (Math.abs(mx - leftEdge) <= 4) return "resize-l";
    if (Math.abs(mx - rightEdge) <= 4) return "resize-r";
    if (mx > leftEdge && mx < rightEdge) return "pan";
    return "brush";
  }

  els.minimap.addEventListener("mousemove", (e) => {
    if (!state.detail || state.minimapDrag) return;
    const bounds = els.minimap.getBoundingClientRect();
    const mode = minimapModeAt(e.clientX - bounds.left, bounds.width);
    els.minimap.style.cursor =
      mode === "resize-l" || mode === "resize-r"
        ? "ew-resize"
        : mode === "pan"
          ? "grab"
          : "crosshair";
  });

  els.minimap.addEventListener("mousedown", (e) => {
    if (e.button !== 0 || !state.detail) return;
    cancelZoomAnim();
    const bounds = els.minimap.getBoundingClientRect();
    const mx = e.clientX - bounds.left;
    const plotW = Math.max(1, bounds.width - FLAME_PAD_X * 2);
    const total = activeTotalDurNs();
    const mode = minimapModeAt(mx, bounds.width);
    const anchorNs = clamp((mx - FLAME_PAD_X) / plotW, 0, 1) * total;

    state.minimapDrag = {
      mode,
      startClientX: e.clientX,
      origStartNs: state.zoomStartNs,
      origEndNs: state.zoomEndNs,
      anchorNs,
    };
  });

  els.minimap.addEventListener("dblclick", () => resetZoom(true));

  // Shared window mousemove / mouseup for sidebar resize, canvas drag, and minimap drag
  window.addEventListener("mousemove", (e) => {
    if (state.sidebarDrag) {
      const nextW = clamp(state.sidebarDrag.origW + (e.clientX - state.sidebarDrag.startX), 240, 580);
      state.sidebarWidth = Math.round(nextW);
      applySidebarState();
      if (state.detail && state.activeTab === "flame") {
        state.minimapCacheKey = "";
        scheduleFlameRender();
      }
      return;
    }

    if (state.canvasDrag && state.detail) {
      const drag = state.canvasDrag;
      const dx = e.clientX - drag.startClientX;
      const dy = e.clientY - drag.startClientY;
      if (!drag.moved && (Math.abs(dx) > 4 || Math.abs(dy) > 4)) {
        drag.moved = true;
        els.tooltip.classList.add("hidden");
        els.canvas.classList.add(drag.isRange ? "selecting" : "dragging");
      }
      if (!drag.moved) return;

      const bounds = els.canvas.getBoundingClientRect();
      const plotW = Math.max(1, bounds.width - FLAME_PAD_X * 2);
      if (drag.isRange) {
        const mx = e.clientX - bounds.left;
        const viewSpan = Math.max(1, state.zoomEndNs - state.zoomStartNs);
        const curTs = state.zoomStartNs + clamp((mx - FLAME_PAD_X) / plotW, 0, 1) * viewSpan;
        state.rangeSelect = {
          startNs: Math.min(drag.rangeAnchorNs, curTs),
          endNs: Math.max(drag.rangeAnchorNs, curTs),
        };
        state.hoverX = mx;
        renderFlameOverlay();
      } else {
        const total = activeTotalDurNs();
        const span = Math.max(1, drag.origEndNs - drag.origStartNs);
        const shiftNs = (-dx / plotW) * span;
        const nextStart = clamp(drag.origStartNs + shiftNs, 0, Math.max(0, total - span));
        state.zoomStartNs = nextStart;
        state.zoomEndNs = Math.min(total, nextStart + span);
        els.flameWrap.scrollTop = Math.max(0, drag.origScrollTop - dy);
        scheduleFlameRender();
      }
      return;
    }

    if (state.minimapDrag && state.detail) {
      const drag = state.minimapDrag;
      const bounds = els.minimap.getBoundingClientRect();
      const plotW = Math.max(1, bounds.width - FLAME_PAD_X * 2);
      const total = activeTotalDurNs();
      const minSpan = isMemoryFlameMetric(effectiveFlameMetric())
        ? Math.min(total, 1)
        : Math.min(total, 1_000);
      const mx = e.clientX - bounds.left;
      const curNs = clamp((mx - FLAME_PAD_X) / plotW, 0, 1) * total;

      if (drag.mode === "pan") {
        const span = Math.max(minSpan, drag.origEndNs - drag.origStartNs);
        const deltaNs = ((e.clientX - drag.startClientX) / plotW) * total;
        const s = clamp(drag.origStartNs + deltaNs, 0, Math.max(0, total - span));
        state.zoomStartNs = s;
        state.zoomEndNs = Math.min(total, s + span);
      } else if (drag.mode === "resize-l") {
        state.zoomStartNs = clamp(curNs, 0, Math.max(0, drag.origEndNs - minSpan));
      } else if (drag.mode === "resize-r") {
        state.zoomEndNs = clamp(curNs, Math.min(total, drag.origStartNs + minSpan), total);
      } else {
        const s = Math.min(drag.anchorNs, curNs);
        const en = Math.max(drag.anchorNs, curNs);
        if (en - s >= minSpan) {
          state.zoomStartNs = s;
          state.zoomEndNs = en;
        }
      }
      scheduleFlameRender();
    }
  });

  window.addEventListener("mouseup", (e) => {
    if (state.sidebarDrag) {
      state.sidebarDrag = null;
      els.sidebarResizer.classList.remove("resizing");
      document.body.style.cursor = "";
      savePrefs({ sidebarWidth: state.sidebarWidth });
      if (state.detail) {
        state.minimapCacheKey = "";
        state.dirtyTabs.flame = true;
        state.dirtyTabs.tree = true;
        renderActiveTab();
      }
    }

    if (state.canvasDrag) {
      const drag = state.canvasDrag;
      state.canvasDrag = null;
      els.canvas.classList.remove("dragging", "selecting");

      if (!drag.moved && state.detail) {
        const bounds = els.canvas.getBoundingClientRect();
        const hit = findRectAt(e.clientX - bounds.left, e.clientY - bounds.top);
        state.rangeSelect = null;
        if (!hit) {
          state.selectedSpan = null;
        } else if (hit.agg) {
          state.selectedSpan = { type: "agg", aggId: hit.agg.id };
        } else if (hit.query) {
          state.selectedSpan = { type: "sql", queryIdx: hit.queryIdx };
        } else if (hit.http) {
          state.selectedSpan = { type: "http", httpIdx: hit.httpIdx };
        } else if (hit.redis) {
          state.selectedSpan = { type: "redis", redisIdx: hit.redisIdx };
        } else if (hit.err) {
          state.selectedSpan = { type: "err", errIdx: hit.errIdx };
        } else {
          state.selectedSpan = { type: "php", nodeId: hit.node.id };
        }
        renderFlameGraph();
        renderSpanInspector();
      } else if (drag.moved && drag.isRange) {
        renderSpanInspector();
      }
    }

    if (state.minimapDrag) {
      state.minimapDrag = null;
    }
  });

  // ---- Global Keyboard Shortcuts ----

  function isEditableTarget(el) {
    if (!el) return false;
    const tag = el.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
  }

  function stepSelectedTrace(delta) {
    const visible = getFilteredTraces();
    if (visible.length === 0) return;
    const curIdx = visible.findIndex((t) => t.id === state.selectedId);
    const nextIdx = curIdx === -1 ? 0 : clamp(curIdx + delta, 0, visible.length - 1);
    const nextTrace = visible[nextIdx];
    if (nextTrace && nextTrace.id !== state.selectedId) {
      selectTrace(nextTrace.id);
      const itemEl = els.traceList.querySelector(`.trace-item[data-id="${nextTrace.id}"]`);
      if (itemEl) itemEl.scrollIntoView({ block: "nearest" });
    }
  }

  window.addEventListener("keydown", (e) => {
    // Ctrl/Cmd + B toggles Requests sidebar anywhere
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
      e.preventDefault();
      toggleSidebar();
      return;
    }

    // Ctrl/Cmd + K focuses active search anywhere
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (state.detail && state.activeTab === "flame") {
        els.flameSearch.focus();
        els.flameSearch.select();
      } else {
        if (state.sidebarCollapsed) toggleSidebar();
        els.filterUri.focus();
        els.filterUri.select();
      }
      return;
    }

    if (e.key === "Escape") {
      if (!els.shortcutsModal.classList.contains("hidden")) {
        els.shortcutsModal.classList.add("hidden");
        return;
      }
      if (isEditableTarget(document.activeElement)) {
        document.activeElement.blur();
        return;
      }
      if (state.trendsOpen) {
        if (state.trendsEndpoint) {
          state.trendsEndpoint = "";
          loadTrends();
        } else {
          closeTrends(true);
        }
        return;
      }
      if (state.rangeSelect) {
        state.rangeSelect = null;
        renderFlameOverlay();
        renderSpanInspector();
        return;
      }
      if (state.selectedSpan) {
        state.selectedSpan = null;
        renderFlameGraph();
        renderSpanInspector();
        return;
      }
      if (state.searchQuery) {
        els.flameSearch.value = "";
        state.searchQuery = "";
        state.searchExactTarget = null;
        recomputeFlameSearch();
        renderFlameGraph();
        return;
      }
      if (state.detail && state.activeTab === "flame") {
        resetZoom(true);
      }
      return;
    }

    if (isEditableTarget(e.target) || e.ctrlKey || e.metaKey || e.altKey) {
      return;
    }

    const key = e.key;
    if (key === "?") {
      e.preventDefault();
      els.shortcutsModal.classList.toggle("hidden");
      return;
    }
    if (!els.shortcutsModal.classList.contains("hidden")) {
      return;
    }

    if (key === "/") {
      e.preventDefault();
      if (state.detail && state.activeTab === "flame") {
        els.flameSearch.focus();
        els.flameSearch.select();
      } else {
        if (state.sidebarCollapsed) toggleSidebar();
        els.filterUri.focus();
        els.filterUri.select();
      }
      return;
    }

    if (key === "b" || key === "B") {
      e.preventDefault();
      toggleSidebar();
      return;
    }

    if (key === "t" || key === "T") {
      e.preventDefault();
      toggleTrends();
      return;
    }

    if (key === "1") {
      activateTab("flame");
      return;
    }
    if (key === "2") {
      activateTab("database");
      return;
    }
    if (key === "3") {
      activateTab("hotspots");
      return;
    }
    if (key === "4") {
      activateTab("tree");
      return;
    }
    if (key === "5") {
      activateTab("compare");
      return;
    }
    if (key === "6") {
      activateTab("network");
      return;
    }
    if (key === "7") {
      activateTab("insights");
      return;
    }
    if (key === "8") {
      activateTab("errors");
      return;
    }
    if (key === "9") {
      activateTab("redis");
      return;
    }
    if (key === "g" || key === "G") {
      activateTab("distributed");
      return;
    }

    if (key === "j" || key === "ArrowDown") {
      e.preventDefault();
      stepSelectedTrace(1);
      return;
    }
    if (key === "k" || key === "ArrowUp") {
      e.preventDefault();
      stepSelectedTrace(-1);
      return;
    }

    if (key === "p" || key === "P") {
      toggleLivePause();
      return;
    }
    if (key === "r" || key === "R") {
      fetchTraces(true);
      fetchStorage();
      if (state.trendsOpen) {
        loadTrends();
      }
      if (state.activeTab === "compare" && state.compareError) {
        loadAndRenderCompare();
      }
      if (state.activeTab === "insights" && state.diagnosisError && state.detail) {
        loadDiagnosis(state.detail.summary.id);
      }
      if (state.activeTab === "distributed" && state.detail && state.detail.summary.trace_id) {
        loadDistributed(state.detail.summary.trace_id);
      }
      showToast("Refreshed traces");
      return;
    }

    if (state.detail && state.activeTab === "flame") {
      const k = key.toLowerCase();
      if (k === "m") {
        e.preventDefault();
        setViewMode(state.viewMode === "timeline" ? "flame" : "timeline");
      } else if (k === "w" || key === "+" || key === "=") {
        e.preventDefault();
        const plotW = Math.max(1, state.sceneW - FLAME_PAD_X * 2);
        const frac = state.hoverX !== null ? clamp((state.hoverX - FLAME_PAD_X) / plotW, 0, 1) : 0.5;
        zoomAroundFraction(frac, 0.72, true);
      } else if (k === "s" || key === "-") {
        e.preventDefault();
        const plotW = Math.max(1, state.sceneW - FLAME_PAD_X * 2);
        const frac = state.hoverX !== null ? clamp((state.hoverX - FLAME_PAD_X) / plotW, 0, 1) : 0.5;
        zoomAroundFraction(frac, 1.38, true);
      } else if (k === "a" || key === "ArrowLeft") {
        e.preventDefault();
        panByFraction(-0.18, true);
      } else if (k === "d" || key === "ArrowRight") {
        e.preventDefault();
        panByFraction(0.18, true);
      } else if (k === "f") {
        e.preventDefault();
        focusSelectedOrRange();
      } else if (key === "0") {
        e.preventDefault();
        resetZoom(true);
      } else if (key === "Enter" && state.searchMatches.length > 0) {
        e.preventDefault();
        jumpToSearchMatch(e.shiftKey ? -1 : 1);
      }
    }
  });

  window.addEventListener("resize", () => {
    if (state.trendsOpen) {
      renderTrendsChart();
    }
    if (!state.detail) return;
    state.minimapCacheKey = "";
    state.dirtyTabs.flame = true;
    state.dirtyTabs.tree = true;
    renderActiveTab();
  });

  function updateDistributedBadge() {
    if (!els.tabDistBadge) return;
    const d = state.distributedData;
    if (d && Array.isArray(d.spans) && d.spans.length > 0) {
      els.tabDistBadge.textContent = String(d.spans.length);
      els.tabDistBadge.className =
        d.error_spans > 0
          ? "badge badge-err"
          : d.orphan_count > 0
            ? "badge badge-warn"
            : d.spans.length > 1
              ? "badge badge-svc"
              : "badge badge-muted";
    } else {
      els.tabDistBadge.textContent = "";
      els.tabDistBadge.className = "badge badge-muted hidden";
    }
  }

  async function loadDistributed(traceId) {
    if (!traceId) {
      state.distributedData = null;
      state.distributedTraceId = "";
      state.distributedError = "";
      state.distributedLoading = false;
      updateDistributedBadge();
      if (state.activeTab === "distributed") renderDistributed();
      return;
    }
    if (state.distributedAbort) {
      state.distributedAbort.abort();
    }
    const controller = new AbortController();
    state.distributedAbort = controller;
    const seq = ++state.distributedSeq;
    state.distributedTraceId = traceId;
    state.distributedLoading = true;
    state.distributedError = "";
    if (state.activeTab === "distributed") renderDistributed();

    try {
      const resp = await fetch(`/api/distributed/${encodeURIComponent(traceId)}`, {
        signal: controller.signal,
      });
      if (seq !== state.distributedSeq) return;
      if (!resp.ok) {
        state.distributedData = null;
        state.distributedError = `HTTP ${resp.status}`;
        state.distributedLoading = false;
        updateDistributedBadge();
        if (state.activeTab === "distributed") renderDistributed();
        return;
      }
      const data = await resp.json();
      if (seq !== state.distributedSeq) return;
      state.distributedData = data;
      state.distributedError = "";
      state.distributedLoading = false;
      updateDistributedBadge();
      if (state.activeTab === "distributed") renderDistributed();
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq !== state.distributedSeq) return;
      state.distributedData = null;
      state.distributedError = "Failed to load distributed trace";
      state.distributedLoading = false;
      updateDistributedBadge();
      if (state.activeTab === "distributed") renderDistributed();
    } finally {
      if (state.distributedAbort === controller) {
        state.distributedAbort = null;
      }
    }
  }

  function renderDistributed() {
    if (!els.distRoot) return;
    if (!state.detail || !state.detail.summary) {
      els.distRoot.innerHTML =
        '<div class="compare-empty">Select a trace to view distributed call flow.</div>';
      return;
    }
    const s = state.detail.summary;
    if (!s.trace_id) {
      els.distRoot.innerHTML =
        '<div class="compare-empty">This trace has no W3C <code>trace_id</code> (captured with an older format or <code>inspector.distributed_tracing=0</code>).</div>';
      return;
    }
    if (state.distributedLoading && !state.distributedData) {
      els.distRoot.innerHTML = '<div class="compare-empty">Loading distributed trace...</div>';
      return;
    }
    if (state.distributedError) {
      els.distRoot.innerHTML = `<div class="compare-empty">Failed to load distributed trace (${esc(state.distributedError)}). <button class="btn btn-sm" data-dist-retry="1">Retry</button></div>`;
      return;
    }
    const dist = state.distributedData;
    if (!dist || !Array.isArray(dist.spans) || dist.spans.length === 0) {
      els.distRoot.innerHTML =
        '<div class="compare-empty">No distributed spans found for this trace ID.</div>';
      return;
    }

    const totalNs = Math.max(1, dist.total_duration_ns || 1);
    const tpStr = s.span_id ? `00-${s.trace_id}-${s.span_id}-01` : s.trace_id;
    const noticeParts = [];
    if (dist.orphan_count > 0) {
      noticeParts.push(
        `${dist.orphan_count} span(s) reference an upstream parent_span_id not stored in this daemon (unprofiled gateway or external caller).`
      );
    }
    if (dist.truncated) {
      noticeParts.push("Distributed trace truncated at daemon span cap.");
    }
    const noticeHtml =
      noticeParts.length > 0
        ? `<div class="db-alert warn">${esc(noticeParts.join(" "))}</div>`
        : "";

    const rowsHtml = dist.spans
      .map((sp) => {
        const sum = sp.summary;
        const isCurrent = sum.id === s.id;
        const svc = sum.service_name || "php";
        const leftPct = clamp(((sp.rel_start_ns || 0) * 100) / totalNs, 0, 99);
        const widthPct = clamp(((sum.duration_ns || 0) * 100) / totalNs, 1, 100 - leftPct);
        const hasErr =
          (sum.error_count || 0) > 0 ||
          (sum.query_errors || 0) > 0 ||
          (sum.http_errors || 0) > 0 ||
          (sum.redis_errors || 0) > 0;
        const barCls = hasErr ? "dist-bar err" : sp.orphan ? "dist-bar orphan" : "dist-bar";
        const padPx = Math.min(sp.depth || 0, 8) * 16;
        const guide =
          (sp.depth || 0) > 0 ? '<span class="dist-tree-guide">&#x2514;&#x2500;</span>' : "";
        const linkBadge =
          sp.link_type === "http_span"
            ? '<span class="badge badge-ok" title="Linked via outbound HTTP child_span_id">http</span>'
            : sp.link_type === "direct_span"
              ? '<span class="badge badge-svc" title="Linked via parent span_id">span</span>'
              : sp.link_type === "orphan"
                ? '<span class="badge badge-warn" title="Parent span not stored locally">orphan</span>'
                : '<span class="badge badge-muted">root</span>';
        const curBadge = isCurrent ? ' <span class="badge badge-accent">current</span>' : "";
        const ioMeta = [
          sum.query_count > 0 ? `${sum.query_count} SQL` : "",
          sum.http_count > 0 ? `${sum.http_count} HTTP` : "",
          (sum.redis_count || 0) > 0 ? `${sum.redis_count} Redis` : "",
          hasErr ? "ERR" : "",
        ]
          .filter(Boolean)
          .join(" · ");

        return `
          <tr class="${isCurrent ? "dist-row-current" : ""}">
            <td class="num"><a href="#" class="dist-id-link" data-dist-open-id="${sum.id}">#${sum.id}</a></td>
            <td>
              <div class="dist-indent" style="padding-left:${padPx}px">
                ${guide}
                <span class="badge badge-svc">${esc(svc)}</span>
                <span class="method-tag">${esc(sum.method)}</span>
                <span class="uri-text" title="${esc(sum.uri)}">${esc(sum.uri)}</span>
                ${curBadge}
              </div>
            </td>
            <td>${linkBadge}</td>
            <td class="muted">${esc(ioMeta || "-")}</td>
            <td class="num">${fmtMs(sum.duration_ns)} ms</td>
            <td>
              <div class="dist-bar-track" title="offset +${fmtMs(sp.rel_start_ns || 0)} ms · dur ${fmtMs(sum.duration_ns)} ms">
                <div class="${barCls}" style="left:${leftPct.toFixed(2)}%;width:${widthPct.toFixed(2)}%"></div>
              </div>
            </td>
            <td><button class="btn btn-sm" data-dist-open-id="${sum.id}">${isCurrent ? "Viewing" : "Open"}</button></td>
          </tr>`;
      })
      .join("");

    els.distRoot.innerHTML = `
      <div class="dist-head-bar">
        <div>
          <span class="muted">W3C traceparent:</span>
          <code class="dist-tp-code">${esc(tpStr)}</code>
        </div>
        <div class="detail-actions">
          <button class="btn btn-sm" data-dist-copy="${esc(tpStr)}">Copy traceparent</button>
          <button class="btn btn-sm" data-dist-retry="1">Refresh</button>
        </div>
      </div>
      <div class="net-summary">
        <div class="kpi"><div class="kpi-label">Services</div><div class="kpi-value">${dist.service_count}</div></div>
        <div class="kpi"><div class="kpi-label">Spans / Requests</div><div class="kpi-value">${dist.spans.length}</div></div>
        <div class="kpi"><div class="kpi-label">Total Wall Time</div><div class="kpi-value">${fmtMs(dist.total_duration_ns)} ms</div></div>
        <div class="kpi"><div class="kpi-label">Error Spans</div><div class="kpi-value ${dist.error_spans > 0 ? "err-text" : ""}">${dist.error_spans}</div></div>
        <div class="kpi"><div class="kpi-label">SQL / HTTP / Redis</div><div class="kpi-value">${dist.total_queries} / ${dist.total_http} / ${dist.total_redis}</div></div>
      </div>
      ${noticeHtml}
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th class="num">ID</th>
              <th>Service &amp; Endpoint</th>
              <th>Link</th>
              <th>I/O</th>
              <th class="num">Duration</th>
              <th class="wf-col">Distributed Timeline</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>`;
  }

  if (els.distRoot) {
    els.distRoot.addEventListener("click", (e) => {
      const openBtn = e.target.closest("[data-dist-open-id]");
      if (openBtn) {
        e.preventDefault();
        const tid = Number(openBtn.dataset.distOpenId);
        if (tid > 0 && tid !== state.selectedId) {
          selectTrace(tid);
        }
        return;
      }
      const copyBtn = e.target.closest("[data-dist-copy]");
      if (copyBtn) {
        copyText(copyBtn.dataset.distCopy || "", "Copied traceparent");
        return;
      }
      const retryBtn = e.target.closest("[data-dist-retry]");
      if (retryBtn && state.detail && state.detail.summary && state.detail.summary.trace_id) {
        loadDistributed(state.detail.summary.trace_id);
      }
    });
  }

  applySidebarState();
  applyViewModeUI();
  fetchTraces();
  fetchStorage();
  connectSse();
})();
