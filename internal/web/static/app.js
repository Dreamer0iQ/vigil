(function () {
  "use strict";

  const state = {
    tab: "overview",
    overview: null,
    history: [],
    ports: [],
    services: [],
    offenderKind: "cpu",
    incidents: [],
    incidentFilter: "all",
    incidentSearch: "",
    activeIncidentId: null,
    activeIncidentNodeId: null,
    vulns: [],
    vulnStatus: "",
    nodes: [],
    trustRules: [],
    provider: null,
    selectedPreset: "openrouter",
    audit: [],
    trace: [],
    tracePaused: false,
    traceFilter: "all",
    sse: null,
    paused: false,
    confirmCallback: null,
    pollTimer: null,
    countdownTimer: null,
  };

  const MAX_TRACE = 250;
  const SSE_EVENTS = [
    "ready",
    "agent_step",
    "signal",
    "signed_event",
    "incident",
    "incident_created",
    "incident_updated",
    "node_online",
    "node_offline",
    "heartbeat",
    "mayday",
    "metrics",
    "audit",
    "killswitch",
    "vuln",
    "vuln_scan",
    "hunt",
    "scan",
    "deploy_phase",
    "cloud_action",
    "config_updated",
    "message",
  ];

  // ---- Utilities ----

  function $(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return (n / Math.pow(1024, i)).toFixed(i >= 2 ? 1 : 0) + " " + units[i];
  }

  function fmtRate(bps) {
    return fmtBytes(bps) + "/s";
  }

  function fmtUSD(v, decimals) {
    const n = Number(v) || 0;
    const d = decimals === undefined ? (n > 0 && n < 0.01 ? 4 : 2) : decimals;
    return "$" + n.toFixed(d);
  }

  function fmtNum(v) {
    return (Number(v) || 0).toLocaleString();
  }

  function fmtTimeShort(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return "—";
    return d.toISOString().slice(11, 19);
  }

  function fmtAgo(iso) {
    if (!iso) return "never";
    const d = new Date(iso);
    if (isNaN(d.getTime()) || d.getFullYear() < 2000) return "never";
    const diff = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (diff < 60) return diff + "s ago";
    if (diff < 3600) return Math.floor(diff / 60) + "m ago";
    if (diff < 86400) return Math.floor(diff / 3600) + "h ago";
    return Math.floor(diff / 86400) + "d ago";
  }

  function fmtRemaining(iso) {
    if (!iso) return "never";
    const d = new Date(iso);
    if (isNaN(d.getTime())) return "—";
    const diff = Math.floor((d.getTime() - Date.now()) / 1000);
    if (diff <= 0) return "expired";
    if (diff < 60) return diff + "s";
    if (diff < 3600) return Math.floor(diff / 60) + "m " + (diff % 60) + "s";
    if (diff < 86400) return Math.floor(diff / 3600) + "h " + Math.floor((diff % 3600) / 60) + "m";
    return Math.floor(diff / 86400) + "d";
  }

  function toast(msg, kind) {
    const c = $("toast-container");
    if (!c) return;
    const el = document.createElement("div");
    el.className = "toast" + (kind ? " " + kind : "");
    el.textContent = msg;
    c.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function severityClass(sev) {
    switch (String(sev || "").toLowerCase()) {
      case "critical": return "badge-crit";
      case "high": return "badge-warn";
      case "warn":
      case "warning": return "badge-warn";
      case "info": return "badge-info";
      default: return "badge-muted";
    }
  }

  function statusClass(st) {
    switch (String(st || "").toLowerCase()) {
      case "ok":
      case "online":
      case "resolved":
      case "confirmed":
      case "fixed":
      case "active": return "badge-ok";
      case "pressure":
      case "resolving":
      case "muted":
      case "applied":
      case "accepted":
      case "deploying":
      case "settling": return "badge-warn";
      case "critical":
      case "tampered":
      case "offline":
      case "failed":
      case "quarantined":
      case "auto_reverted": return "badge-crit";
      case "contained":
      case "compromise": return "badge-info";
      default: return "badge-muted";
    }
  }

  async function api(path, opts) {
    const init = Object.assign({ credentials: "same-origin", headers: {} }, opts || {});
    if (init.body && typeof init.body === "object" && !(init.body instanceof FormData)) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(init.body);
    }
    const res = await fetch(path, init);
    if (res.status === 401 && path !== "/api/login") {
      showLogin();
      throw new Error("unauthorized");
    }
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (_) {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error((data && data.error) || ("HTTP " + res.status));
    }
    return data;
  }

  // ---- Theme ----

  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("vigil_theme", next); } catch (_) {}
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem("vigil_theme") || "dark";
    } catch (_) {}
    applyTheme(saved);
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "light" ? "dark" : "light");
  }

  // ---- Auth ----

  function showLogin() {
    disconnectSSE();
    stopTimers();
    $("app-shell").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    closeDrawer();
  }

  function showApp() {
    $("login-view").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    connectSSE();
    startTimers();
  }

  async function handleLoginSubmit(e) {
    e.preventDefault();
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    const token = $("login-token").value.trim();
    if (!token) return;
    try {
      await api("/api/login", { method: "POST", body: { token } });
      $("login-token").value = "";
      showApp();
      await loadAll();
    } catch (err) {
      errEl.textContent = err.message === "unauthorized" ? "Invalid access token." : err.message;
      errEl.classList.remove("hidden");
    }
  }

  async function handleLogout() {
    try { await api("/api/logout", { method: "POST" }); } catch (_) {}
    showLogin();
  }

  // ---- Navigation ----

  function switchTab(name) {
    state.tab = name;
    document.querySelectorAll(".tab").forEach((el) => {
      el.classList.toggle("active", el.dataset.tab === name);
    });
    document.querySelectorAll(".view").forEach((el) => {
      el.classList.toggle("active", el.id === "view-" + name);
    });
    try { history.replaceState(null, "", "#" + name); } catch (_) {}

    if (name === "overview") refreshOverview();
    if (name === "incidents") loadIncidents();
    if (name === "vulns") loadVulns();
    if (name === "nodes") { loadNodes(); loadTrust(); }
    if (name === "providers") loadProviders();
    if (name === "audit") loadAudit();
  }

  // ---- SVG Sparkline ----

  function renderSparkline(svgEl, values, fixedMax, colorVar) {
    if (!svgEl) return;
    const W = 320, H = 76, PAD = 6;
    if (!values || values.length === 0) {
      svgEl.innerHTML = `<line x1="0" y1="${H / 2}" x2="${W}" y2="${H / 2}" stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3"/>`;
      return;
    }
    const maxVal = fixedMax !== null && fixedMax !== undefined
      ? Math.max(fixedMax, Math.max.apply(null, values), 1e-6)
      : Math.max(Math.max.apply(null, values), 1e-6);
    const minVal = fixedMax !== null && fixedMax !== undefined ? 0 : Math.min.apply(null, values);
    const span = Math.max(maxVal - minVal, 1e-6);

    const pts = values.map((v, i) => {
      const x = values.length === 1 ? W : (i / (values.length - 1)) * W;
      const y = H - PAD - ((v - minVal) / span) * (H - PAD * 2);
      return [x.toFixed(1), y.toFixed(1)];
    });
    const linePath = pts.map((p, i) => (i === 0 ? "M" : "L") + p[0] + "," + p[1]).join(" ");
    const areaPath = linePath + ` L${W},${H} L0,${H} Z`;
    const stroke = colorVar || "var(--spark-stroke)";

    svgEl.innerHTML =
      `<line x1="0" y1="${H / 2}" x2="${W}" y2="${H / 2}" stroke="var(--border)" stroke-width="1"/>` +
      `<path d="${areaPath}" fill="var(--spark-fill)"/>` +
      `<path d="${linePath}" fill="none" stroke="${stroke}" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>`;
  }

  function statsOf(values) {
    if (!values.length) return { min: 0, avg: 0, max: 0 };
    let min = values[0], max = values[0], sum = 0;
    for (const v of values) {
      if (v < min) min = v;
      if (v > max) max = v;
      sum += v;
    }
    return { min, avg: sum / values.length, max };
  }

  // ---- Overview ----

  async function refreshOverview() {
    try {
      const [ov, hist, ports, services] = await Promise.all([
        api("/api/overview"),
        api("/api/metrics/history?limit=60&minutes=60"),
        api("/api/ports"),
        api("/api/services"),
      ]);
      state.overview = ov;
      state.history = Array.isArray(hist) ? hist : [];
      state.ports = Array.isArray(ports) ? ports : [];
      state.services = Array.isArray(services) ? services : [];
      renderOverview();
    } catch (_) {}
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;

    $("header-node").textContent = ov.node_name || "local";
    $("header-role").textContent = ov.role || "solo";

    const phaseEl = $("header-phase");
    if (ov.deploy_phase && ov.deploy_phase !== "normal") {
      phaseEl.textContent = ov.deploy_phase + (ov.work_until ? " · " + fmtRemaining(ov.work_until) : "");
      phaseEl.classList.remove("hidden");
    } else {
      phaseEl.classList.add("hidden");
    }

    setKillSwitchUI(Boolean(ov.paused));

    // Banner
    const status = String(ov.status || "ok").toLowerCase();
    const banner = $("survival-banner");
    banner.className = "banner banner-" + status;
    const badge = $("survival-badge");
    badge.textContent = status.toUpperCase();
    badge.className = "badge " + statusClass(status);
    $("survival-headline").textContent =
      status === "critical" ? "Critical resource pressure" :
      status === "pressure" ? "Elevated host pressure" : "System healthy";

    const surv = ov.survival || {};
    const memUsedPct = surv.mem_total_bytes > 0
      ? ((surv.mem_total_bytes - surv.mem_avail_bytes) / surv.mem_total_bytes) * 100
      : 0;
    const swapPct = surv.swap_total_bytes > 0
      ? (surv.swap_used_bytes / surv.swap_total_bytes) * 100
      : 0;
    $("survival-meta").textContent =
      `Load ${(surv.load1 || 0).toFixed(2)} / ${(surv.load5 || 0).toFixed(2)} / ${(surv.load15 || 0).toFixed(2)}` +
      ` · Mem ${memUsedPct.toFixed(1)}% used` +
      ` · Disk ${(surv.disk_pct || 0).toFixed(1)}%` +
      ` · Swap ${swapPct.toFixed(1)}%` +
      ` · OOM ${surv.oom_kills_recent || 0}`;

    // KPIs
    $("kpi-ports").textContent = fmtNum(ov.exposed_ports);
    $("kpi-ports-sub").textContent = `${ov.open_proxy_count || 0} proxy · ${ov.ssrf_count || 0} SSRF`;
    $("kpi-incidents").textContent = fmtNum(ov.active_incidents);
    $("kpi-incidents-sub").textContent = `${ov.critical_incidents || 0} critical`;
    $("kpi-vulns").textContent = fmtNum(ov.open_vulns);
    $("kpi-vulns-sub").textContent = `${ov.kev_vulns || 0} KEV`;
    $("kpi-nodes").textContent = `${ov.online_nodes || 0}/${ov.node_count || 0}`;
    $("kpi-spend").textContent = fmtUSD(ov.daily_spend_usd || 0);
    $("kpi-spend-sub").textContent = `of ${fmtUSD(ov.daily_budget_usd || 0, 2)} budget`;
    $("kpi-cache").textContent = (Number(ov.cache_hit_pct) || 0).toFixed(1) + "%";

    // Tab badges
    const incBadge = $("tab-badge-incidents");
    if (ov.active_incidents > 0) {
      incBadge.textContent = ov.active_incidents;
      incBadge.classList.remove("hidden");
    } else {
      incBadge.classList.add("hidden");
    }
    const vulnBadge = $("tab-badge-vulns");
    if (ov.open_vulns > 0) {
      vulnBadge.textContent = ov.open_vulns;
      vulnBadge.classList.remove("hidden");
    } else {
      vulnBadge.classList.add("hidden");
    }

    // Sparklines
    const hist = state.history;
    const cpuVals = hist.map((m) => Number(m.cpu_pct) || 0);
    const ramVals = hist.map((m) => (Number(m.mem_avail_bytes) || 0) / (1024 * 1024 * 1024));
    const psiVals = hist.map((m) => (m.psi && m.psi.mem ? Number(m.psi.mem.full_avg10) || 0 : 0));

    const curCPU = cpuVals.length ? cpuVals[cpuVals.length - 1] : (Number(surv.cpu_pct) || 0);
    const cpuStats = statsOf(cpuVals.length ? cpuVals : [curCPU]);
    $("spark-cpu-val").textContent = curCPU.toFixed(1) + "%";
    $("spark-cpu-meta").textContent = `min ${cpuStats.min.toFixed(1)}% · avg ${cpuStats.avg.toFixed(1)}% · max ${cpuStats.max.toFixed(1)}%`;
    renderSparkline($("spark-cpu"), cpuVals, 100, curCPU >= 85 ? "var(--crit)" : curCPU >= 65 ? "var(--warn)" : "var(--spark-stroke)");

    const curRAM = ramVals.length ? ramVals[ramVals.length - 1] : ((Number(surv.mem_avail_bytes) || 0) / (1024 * 1024 * 1024));
    const ramTotalGB = surv.mem_total_bytes > 0 ? surv.mem_total_bytes / (1024 * 1024 * 1024) : null;
    const ramStats = statsOf(ramVals.length ? ramVals : [curRAM]);
    $("spark-ram-val").textContent = curRAM > 0 ? curRAM.toFixed(2) + " GB" : "—";
    $("spark-ram-meta").textContent = curRAM > 0 ? `min ${ramStats.min.toFixed(2)}G · avg ${ramStats.avg.toFixed(2)}G · max ${ramStats.max.toFixed(2)}G` : "min — · avg — · max —";
    renderSparkline($("spark-ram"), ramVals, ramTotalGB, "var(--info)");

    const curPSI = psiVals.length ? psiVals[psiVals.length - 1] : (surv.psi && surv.psi.mem ? Number(surv.psi.mem.full_avg10) || 0 : 0);
    const psiStats = statsOf(psiVals.length ? psiVals : [curPSI]);
    $("spark-psi-val").textContent = curPSI.toFixed(2) + "%";
    $("spark-psi-meta").textContent = `min ${psiStats.min.toFixed(2)}% · avg ${psiStats.avg.toFixed(2)}% · max ${psiStats.max.toFixed(2)}%`;
    renderSparkline($("spark-psi"), psiVals, null, curPSI >= 5 ? "var(--crit)" : curPSI >= 1 ? "var(--warn)" : "var(--ok)");

    renderOffenders();
    renderPorts();
    renderServices();
  }

  function renderOffenders() {
    const tbody = $("offenders-tbody");
    const surv = (state.overview && state.overview.survival) || {};
    let list = [];
    if (state.offenderKind === "cpu") list = surv.top_cpu || [];
    if (state.offenderKind === "mem") list = surv.top_mem || [];
    if (state.offenderKind === "io") list = surv.top_io || [];

    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No ${esc(state.offenderKind.toUpperCase())} offenders recorded.</td></tr>`;
      return;
    }

    tbody.innerHTML = list.slice(0, 8).map((p) => {
      const usage = state.offenderKind === "cpu"
        ? (Number(p.cpu_pct) || 0).toFixed(1) + "%"
        : state.offenderKind === "mem"
          ? fmtBytes(p.rss_bytes)
          : fmtRate((Number(p.read_bps) || 0) + (Number(p.write_bps) || 0));
      const flags = [];
      if (p.is_protected) flags.push(`<span class="badge badge-info">protected</span>`);
      if (p.is_interactive) flags.push(`<span class="badge badge-muted">tty</span>`);
      return `<tr>
        <td class="mono num muted">${esc(p.pid)}</td>
        <td><div class="cell-title mono">${esc(p.name)}</div><div class="cell-sub">${esc((p.cmdline || "").slice(0, 64))}</div></td>
        <td class="mono muted">${esc(p.user || "—")}</td>
        <td class="right mono num">${esc(usage)}</td>
        <td><div class="badge-row">${flags.join("") || "—"}</div></td>
      </tr>`;
    }).join("");
  }

  function renderPorts() {
    const tbody = $("ports-tbody");
    const ports = state.ports;
    $("ports-count-pill").textContent = ports.length;
    if (!ports.length) {
      tbody.innerHTML = `<tr><td colspan="3" class="empty-cell">No listening ports reported.</td></tr>`;
      return;
    }
    tbody.innerHTML = ports.map((p) => {
      const flags = [];
      if (p.public) flags.push(`<span class="badge badge-warn">PUBLIC</span>`);
      else flags.push(`<span class="badge badge-muted">LOCAL</span>`);
      if (p.open_proxy) flags.push(`<span class="badge badge-crit">OPEN PROXY</span>`);
      else if (p.is_proxy) flags.push(`<span class="badge badge-info">PROXY ×${esc(p.proxy_fan_out)}</span>`);
      if (p.loopback_ssrf) flags.push(`<span class="badge badge-crit">SSRF</span>`);
      return `<tr>
        <td class="mono num"><div>${esc(p.local_addr)}:${esc(p.port)}</div><div class="cell-sub">${esc(p.proto || "tcp")}</div></td>
        <td><div class="cell-title">${esc(p.process_name || "unknown")}</div><div class="cell-sub">${esc(p.service || (p.user ? "user: " + p.user : ""))}</div></td>
        <td><div class="badge-row">${flags.join("")}</div></td>
      </tr>`;
    }).join("");
  }

  function renderServices() {
    const tbody = $("services-tbody");
    const svcs = state.services;
    $("services-count-pill").textContent = svcs.length;
    if (!svcs.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No services reported.</td></tr>`;
      return;
    }
    tbody.innerHTML = svcs.map((s) => {
      const risks = [];
      if (s.privileged) risks.push(`<span class="badge badge-crit">PRIV</span>`);
      if (s.docker_sock_mounted) risks.push(`<span class="badge badge-crit">DOCKER.SOCK</span>`);
      return `<tr>
        <td class="mono cell-title">${esc(s.name)}</td>
        <td><span class="badge badge-muted">${esc(s.kind || "systemd")}</span></td>
        <td><span class="badge ${s.active ? "badge-ok" : "badge-muted"}">${esc(s.state || (s.active ? "active" : "inactive"))}</span></td>
        <td><span class="badge ${s.healthy ? "badge-ok" : "badge-warn"}">${s.healthy ? "healthy" : "degraded"}</span></td>
        <td class="right mono num">${esc(s.restarts || 0)}</td>
        <td class="mono muted">${esc(s.user || "—")}</td>
        <td><div class="badge-row">${risks.join("") || `<span class="muted">—</span>`}</div></td>
      </tr>`;
    }).join("");
  }

  // ---- Incidents ----

  async function loadIncidents() {
    try {
      const q = state.incidentFilter && state.incidentFilter !== "all"
        ? "?filter=" + encodeURIComponent(state.incidentFilter)
        : "";
      const list = await api("/api/incidents" + q);
      state.incidents = Array.isArray(list) ? list : [];
      renderIncidents();
    } catch (_) {}
  }

  function renderIncidents() {
    const tbody = $("incidents-tbody");
    const term = state.incidentSearch.trim().toLowerCase();
    const list = state.incidents.filter((inc) => {
      if (!term) return true;
      return (
        (inc.title || "").toLowerCase().includes(term) ||
        (inc.source || "").toLowerCase().includes(term) ||
        (inc.node_id || "").toLowerCase().includes(term) ||
        (inc.verdict || "").toLowerCase().includes(term)
      );
    });
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No incidents match this filter.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((inc) => `
      <tr data-incident-id="${esc(inc.id)}">
        <td><span class="badge ${severityClass(inc.severity)}">${esc(inc.severity)}</span></td>
        <td>
          <div class="cell-title">${esc(inc.title)}</div>
          <div class="cell-sub">${esc(inc.source)} · ${esc(inc.id)}</div>
        </td>
        <td class="mono muted">${esc(inc.node_id || "local")}</td>
        <td><span class="badge ${inc.verdict === "compromise" ? "badge-crit" : "badge-muted"}">${esc(inc.verdict || "pending")}</span></td>
        <td><span class="badge ${statusClass(inc.status)}">${esc(inc.status)}</span></td>
        <td class="right mono num muted">${esc(fmtAgo(inc.updated_at || inc.created_at))}</td>
      </tr>
    `).join("");
    tbody.querySelectorAll("tr[data-incident-id]").forEach((tr) => {
      tr.addEventListener("click", () => openIncident(tr.dataset.incidentId));
    });
  }

  async function openIncident(id) {
    try {
      const data = await api("/api/incidents/" + encodeURIComponent(id));
      const inc = data.incident;
      const steps = data.agent_steps || [];
      const artifacts = data.evidence || [];
      state.activeIncidentId = inc.id;
      state.activeIncidentNodeId = inc.node_id || "local";

      $("drawer-severity").className = "badge " + severityClass(inc.severity);
      $("drawer-severity").textContent = inc.severity || "info";
      $("drawer-status").className = "badge " + statusClass(inc.status);
      $("drawer-status").textContent = inc.status || "open";
      $("drawer-verdict").className = "badge " + (inc.verdict === "compromise" ? "badge-crit" : "badge-info");
      $("drawer-verdict").textContent = inc.verdict || "pending";
      $("drawer-title").textContent = inc.title || inc.id;
      $("drawer-meta").textContent = `${inc.id} · node=${inc.node_id || "local"} · source=${inc.source || "—"} · action=${inc.recommended_action || "none"}`;
      $("drawer-summary").textContent = inc.summary || "No summary recorded yet.";

      $("drawer-export-md").href = "/api/incidents/" + encodeURIComponent(inc.id) + "/export?format=md";
      $("drawer-export-html").href = "/api/incidents/" + encodeURIComponent(inc.id) + "/export?format=html";

      if (inc.proposed_plan) {
        $("drawer-plan").textContent = inc.proposed_plan;
        $("drawer-plan-wrap").classList.remove("hidden");
      } else {
        $("drawer-plan-wrap").classList.add("hidden");
      }

      if (inc.evidence) {
        $("drawer-evidence").textContent = inc.evidence;
        $("drawer-evidence-wrap").classList.remove("hidden");
      } else {
        $("drawer-evidence-wrap").classList.add("hidden");
      }

      $("drawer-steps-count").textContent = steps.length;
      $("drawer-steps").innerHTML = steps.length
        ? steps.map((st) => `
          <div class="step-card">
            <div class="step-head">
              <div><span class="badge badge-muted">#${esc(st.step_num)}</span> <span class="badge badge-info">${esc(st.phase)}</span> ${st.tool_name ? `<code>${esc(st.tool_name)}</code>` : ""}</div>
              <div class="muted num">${esc(st.duration_ms || 0)}ms · ${fmtUSD(st.cost_usd || 0, 5)} · ${esc((st.tokens_in || 0) + (st.tokens_out || 0))} tok</div>
            </div>
            ${st.reasoning ? `<div class="detail-text">${esc(st.reasoning)}</div>` : ""}
            ${st.tool_args ? `<details class="step-details"><summary>Tool args</summary><pre class="code-box">${esc(st.tool_args)}</pre></details>` : ""}
            ${st.tool_output ? `<details class="step-details"><summary>Tool output</summary><pre class="code-box">${esc(st.tool_output)}</pre></details>` : ""}
          </div>
        `).join("")
        : `<div class="muted">No agent steps recorded.</div>`;

      $("drawer-artifacts-count").textContent = artifacts.length;
      $("drawer-artifacts").innerHTML = artifacts.length
        ? artifacts.map((ev) => `
          <div class="step-card">
            <div class="step-head"><span class="badge badge-muted">${esc(ev.kind)}</span><span class="mono muted">${esc(ev.path)}</span></div>
            <div class="detail-text">${esc(ev.summary)}</div>
          </div>
        `).join("")
        : `<div class="muted">No forensic artifacts attached.</div>`;

      $("drawer-backdrop").classList.remove("hidden");
      $("incident-drawer").classList.remove("hidden");
    } catch (err) {
      toast("Failed to load incident: " + err.message, "err");
    }
  }

  function closeDrawer() {
    state.activeIncidentId = null;
    state.activeIncidentNodeId = null;
    $("drawer-backdrop").classList.add("hidden");
    $("incident-drawer").classList.add("hidden");
  }

  async function handleIncidentAction(action) {
    const id = state.activeIncidentId;
    if (!id) return;
    if (action === "cloud_lock" || action === "cloud_snap_off") {
      const nodeId = state.activeIncidentNodeId || "local";
      const cloudAct = action === "cloud_lock" ? "firewall_lock" : "snap_off";
      const label = action === "cloud_lock" ? "Cloud Firewall Lock" : "Snapshot & Power Off";
      openConfirm(label, `Execute "${label}" on node "${nodeId}" via out-of-band cloud controller?`, async () => {
        try {
          const res = await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action: cloudAct } });
          toast(`${label} completed` + (res.snapshot_id ? ` (${res.snapshot_id})` : ""), "ok");
          await Promise.all([openIncident(id), loadIncidents(), refreshOverview()]);
        } catch (err) {
          toast(err.message, "err");
        }
      });
      return;
    }
    try {
      if (action === "trust") {
        await api(`/api/incidents/${encodeURIComponent(id)}/trust`, { method: "POST", body: { ttl_days: 30 } });
        toast("Added 30d trust rule", "ok");
      } else if (action === "mute") {
        await api(`/api/incidents/${encodeURIComponent(id)}/mute`, { method: "POST", body: { hours: 24 } });
        toast("Incident muted for 24h", "ok");
      } else {
        await api(`/api/incidents/${encodeURIComponent(id)}/resolve`, { method: "POST", body: { action } });
        toast("Action applied: " + action, "ok");
      }
      await Promise.all([openIncident(id), loadIncidents(), refreshOverview()]);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  // ---- Live Trace (SSE) ----

  function setSSEIndicator(status, label) {
    const el = $("sse-indicator");
    el.className = "sse-status " + status;
    const text = el.querySelector(".sse-text");
    if (text) text.textContent = label;
  }

  function connectSSE() {
    disconnectSSE();
    setSSEIndicator("", "Connecting");
    const es = new EventSource("/api/stream");
    state.sse = es;

    es.onopen = () => setSSEIndicator("connected", "Live");
    es.onerror = () => setSSEIndicator("disconnected", "Reconnecting");

    for (const type of SSE_EVENTS) {
      es.addEventListener(type, (e) => {
        let payload = null;
        try { payload = JSON.parse(e.data); } catch (_) { payload = { raw: e.data }; }
        onSSEEvent(type, payload);
      });
    }
  }

  function disconnectSSE() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
  }

  function onSSEEvent(type, ev) {
    if (type === "ready") {
      setSSEIndicator("connected", "Live");
      return;
    }
    if (type === "killswitch" && ev && ev.payload && typeof ev.payload.paused === "boolean") {
      setKillSwitchUI(ev.payload.paused);
    }
    if ((type === "incident" || type === "incident_created" || type === "incident_updated" || type === "mayday") && state.tab === "incidents") {
      loadIncidents();
    }
    if ((type === "node_online" || type === "node_offline") && state.tab === "nodes") {
      loadNodes();
    }
    if ((type === "vuln" || type === "vuln_scan") && state.tab === "vulns") {
      loadVulns();
    }
    if (type === "audit" && state.tab === "audit") {
      loadAudit();
    }
    if (
      type === "deploy_phase" ||
      type === "metrics" ||
      type === "incident_created" ||
      type === "incident_updated" ||
      type === "node_online" ||
      type === "node_offline"
    ) {
      refreshOverview();
    }

    if (state.tracePaused) return;
    state.trace.unshift({ type, ev, ts: (ev && ev.ts) || new Date().toISOString() });
    if (state.trace.length > MAX_TRACE) state.trace.length = MAX_TRACE;
    renderTrace();
  }

  function matchesTraceFilter(type, filter) {
    if (filter === "all") return true;
    if (filter === "incident") {
      return type === "incident" || type === "incident_created" || type === "incident_updated";
    }
    if (filter === "signal") {
      return type === "signal" || type === "signed_event";
    }
    if (filter === "heartbeat") {
      return type === "heartbeat" || type === "node_online" || type === "node_offline";
    }
    return type === filter;
  }

  function renderTrace() {
    const listEl = $("trace-list");
    const filtered = state.trace.filter((item) => matchesTraceFilter(item.type, state.traceFilter));
    $("trace-count").textContent = filtered.length + " events";

    if (!filtered.length) {
      listEl.innerHTML = `<div class="empty-state">Waiting for ${state.traceFilter === "all" ? "live events" : esc(state.traceFilter) + " events"} on <code>/api/stream</code>…</div>`;
      return;
    }

    listEl.innerHTML = filtered.map((item) => {
      const ev = item.ev || {};
      const p = ev.payload;
      let msg = "";
      let cost = "";
      if (item.type === "agent_step" && p && typeof p === "object") {
        msg = `${p.phase || "step"} ${p.tool_name ? "[" + p.tool_name + "] " : ""}${p.reasoning || p.tool_output || ""}`.trim();
        const tok = (p.tokens_in || 0) + (p.tokens_out || 0);
        if (tok > 0 || p.cost_usd) {
          cost = `${tok} tok · ${fmtUSD(p.cost_usd || 0, 5)}`;
        }
      } else if (typeof p === "string") {
        msg = p;
      } else if (p !== null && p !== undefined) {
        msg = JSON.stringify(p);
      }
      if (msg.length > 280) msg = msg.slice(0, 280) + "…";

      const scope = [ev.node_id, ev.incident_id].filter(Boolean).join(" / ") || "system";
      const badgeCls = item.type === "mayday" ? "badge-crit"
        : item.type === "incident" ? "badge-warn"
        : item.type === "agent_step" ? "badge-info"
        : item.type === "heartbeat" ? "badge-ok"
        : "badge-muted";

      return `<div class="trace-row">
        <span class="trace-ts">${esc(fmtTimeShort(item.ts))}</span>
        <span class="badge ${badgeCls}">${esc(item.type)}</span>
        <span class="trace-scope">${esc(scope)}</span>
        <span class="trace-msg">${esc(msg)}</span>
        <span class="trace-cost">${esc(cost)}</span>
      </div>`;
    }).join("");
  }

  // ---- Vulnerabilities ----

  async function loadVulns() {
    try {
      const q = state.vulnStatus ? "?status=" + encodeURIComponent(state.vulnStatus) : "";
      const list = await api("/api/vulns" + q);
      state.vulns = Array.isArray(list) ? list : [];
      renderVulns();
    } catch (_) {}
  }

  function renderVulns() {
    const tbody = $("vulns-tbody");
    const list = state.vulns;
    let kev = 0, exposed = 0;
    for (const v of list) {
      if (v.kev) kev++;
      if (v.exposed) exposed++;
    }
    $("vuln-summary").textContent = `${list.length} total · ${kev} KEV · ${exposed} exposed`;

    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No vulnerabilities recorded.</td></tr>`;
      return;
    }

    tbody.innerHTML = list.map((v) => `
      <tr>
        <td class="mono">
          <div class="badge-row">
            <strong>${esc(v.cve)}</strong>
            ${v.kev ? `<span class="badge badge-crit">KEV</span>` : ""}
          </div>
          <div class="cell-sub">${esc((v.summary || "").slice(0, 60))}</div>
        </td>
        <td class="mono num">
          <span class="badge ${v.cvss >= 9 ? "badge-crit" : v.cvss >= 7 ? "badge-warn" : "badge-muted"}">${(Number(v.cvss) || 0).toFixed(1)}</span>
        </td>
        <td class="mono"><div>${esc(v.pkg)}</div><div class="cell-sub">${esc(v.version)} · ${esc(v.ecosystem)}</div></td>
        <td class="mono muted">${esc(v.service || "—")}</td>
        <td><span class="badge ${v.exposed ? "badge-crit" : "badge-muted"}">${v.exposed ? "EXPOSED" : "LOCAL"}</span></td>
        <td>${v.patch_available ? `<span class="badge badge-ok">${esc(v.patch_version || "yes")}</span>` : `<span class="badge badge-muted">none</span>`}</td>
        <td><span class="badge ${statusClass(v.status)}">${esc(v.status)}</span></td>
        <td class="right">
          <div class="action-group">
            ${v.status !== "quarantined"
              ? `<button class="btn btn-xs btn-danger" data-vuln-act="quarantine" data-id="${esc(v.id)}" type="button">Quarantine</button>`
              : `<button class="btn btn-xs" data-vuln-act="restore" data-id="${esc(v.id)}" type="button">Restore</button>`}
            ${v.status !== "accepted"
              ? `<button class="btn btn-xs" data-vuln-act="accept" data-id="${esc(v.id)}" type="button">Accept 7d</button>`
              : ""}
          </div>
        </td>
      </tr>
    `).join("");

    tbody.querySelectorAll("button[data-vuln-act]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const act = btn.dataset.vulnAct;
        const id = btn.dataset.id;
        try {
          if (act === "accept") {
            await api(`/api/vulns/${encodeURIComponent(id)}/accept`, { method: "POST", body: { days: 7 } });
            toast("Accepted risk for 7 days", "ok");
          } else {
            await api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" });
            toast(act === "quarantine" ? "Service quarantined" : "Service restored", "ok");
          }
          await Promise.all([loadVulns(), refreshOverview()]);
        } catch (err) {
          toast(err.message, "err");
        }
      });
    });
  }

  // ---- Nodes & Trust ----

  async function loadNodes() {
    try {
      const list = await api("/api/nodes");
      state.nodes = Array.isArray(list) ? list : [];
      renderNodes();
    } catch (_) {}
  }

  function renderNodes() {
    const tbody = $("nodes-tbody");
    const list = state.nodes;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No remote nodes enrolled. Use Add Node in hub mode to generate a join command.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((n) => `
      <tr>
        <td>
          <div class="cell-title mono">${esc(n.name || n.id)}</div>
          <div class="cell-sub">${esc(n.id)} ${n.remote_addr ? "· " + esc(n.remote_addr) : ""}</div>
        </td>
        <td><span class="badge ${statusClass(n.status)}">${esc(n.status || "offline")}</span></td>
        <td class="mono num muted">${esc(fmtAgo(n.last_heartbeat))}</td>
        <td class="right mono num">${esc(n.last_seq || 0)}</td>
        <td class="mono muted">${esc((n.binary_sha256 || "—").slice(0, 12))}</td>
        <td class="mono muted">${esc(n.cloud_provider || "—")}</td>
        <td class="right">
          <div class="action-group">
            <button class="btn btn-xs" data-cloud="firewall_lock" data-id="${esc(n.id)}" data-name="${esc(n.name || n.id)}" type="button">Cloud Lock</button>
            <button class="btn btn-xs" data-cloud="snapshot" data-id="${esc(n.id)}" data-name="${esc(n.name || n.id)}" type="button">Snapshot</button>
            <button class="btn btn-xs btn-danger" data-cloud="power_off" data-id="${esc(n.id)}" data-name="${esc(n.name || n.id)}" type="button">Snap+Off</button>
          </div>
        </td>
      </tr>
    `).join("");

    tbody.querySelectorAll("button[data-cloud]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const action = btn.dataset.cloud;
        const id = btn.dataset.id;
        const name = btn.dataset.name;
        const cloudAct = action === "power_off" ? "snap_off" : action;
        const label = action === "power_off" ? "Snapshot & Power Off" : action === "firewall_lock" ? "Cloud Firewall Lock" : "Create Snapshot";
        openConfirm(label, `Execute "${label}" on node "${name}" via out-of-band cloud controller?`, async () => {
          try {
            const res = await api(`/api/nodes/${encodeURIComponent(id)}/cloud`, { method: "POST", body: { action: cloudAct } });
            toast(`${label} completed` + (res.snapshot_id ? ` (${res.snapshot_id})` : ""), "ok");
          } catch (err) {
            toast(err.message, "err");
          }
        });
      });
    });
  }

  async function loadTrust() {
    try {
      const list = await api("/api/trust");
      state.trustRules = Array.isArray(list) ? list : [];
      renderTrust();
    } catch (_) {}
  }

  function renderTrust() {
    const tbody = $("trust-tbody");
    const list = state.trustRules;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No trust rules configured.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((r) => `
      <tr>
        <td><span class="badge badge-info">${esc(r.scope)}</span></td>
        <td class="mono">${esc(r.match_expr)}</td>
        <td class="muted">${esc(r.note || "—")}</td>
        <td class="mono num muted">${r.expires_at ? esc(fmtRemaining(r.expires_at)) : "never"}</td>
        <td class="right"><button class="btn btn-xs btn-danger" data-del-trust="${esc(r.id)}" type="button">Delete</button></td>
      </tr>
    `).join("");

    tbody.querySelectorAll("button[data-del-trust]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await api(`/api/trust/${encodeURIComponent(btn.dataset.delTrust)}`, { method: "DELETE" });
          toast("Trust rule removed", "ok");
          loadTrust();
        } catch (err) {
          toast(err.message, "err");
        }
      });
    });
  }

  // ---- Providers & Budget ----

  async function loadProviders() {
    try {
      const p = await api("/api/providers");
      state.provider = p;
      renderProviders(p);
    } catch (_) {}
  }

  function renderProviders(p) {
    if (!p) return;
    state.selectedPreset = p.preset || "openrouter";
    document.querySelectorAll("#preset-selector .seg").forEach((el) => {
      el.classList.toggle("active", el.dataset.preset === state.selectedPreset);
    });

    $("prov-base-url").value = p.base_url || "";
    $("prov-model").value = p.model || "";
    $("prov-api-key").value = "";
    $("prov-api-key").placeholder = p.has_api_key ? "Key saved (leave blank to keep)" : "Enter API key";

    $("prov-tier2-enabled").checked = Boolean(p.tier2_enabled);
    $("prov-tier2-url").value = p.tier2_base_url || "";
    $("prov-tier2-model").value = p.tier2_model || "";
    $("prov-tier2-key").value = "";
    $("prov-tier2-key").placeholder = p.has_tier2_api_key ? "Tier 2 key saved (leave blank to keep)" : "Optional Tier 2 key";

    $("prov-budget").value = p.daily_budget_usd !== undefined ? p.daily_budget_usd : 2;
    $("prov-cost-in").value = p.input_cost_per_m !== undefined ? p.input_cost_per_m : 0;
    $("prov-cost-out").value = p.output_cost_per_m !== undefined ? p.output_cost_per_m : 0;
    $("prov-cost-cache").value = p.cached_input_cost_per_m !== undefined ? p.cached_input_cost_per_m : 0;

    const keyBadge = $("provider-key-badge");
    keyBadge.className = "badge " + (p.has_api_key ? "badge-ok" : "badge-warn");
    keyBadge.textContent = p.has_api_key ? "Key Configured" : "No Key";

    const spend = Number(p.today_spend_usd) || 0;
    const budget = Number(p.daily_budget_usd) || 0;
    const pct = budget > 0 ? Math.min(100, (spend / budget) * 100) : 0;
    $("budget-spend").textContent = fmtUSD(spend, 4);
    $("budget-limit").textContent = "/ " + fmtUSD(budget, 2);
    const bar = $("budget-bar");
    bar.style.width = pct.toFixed(1) + "%";
    bar.className = "progress-fill" + (pct >= 90 ? " crit" : pct >= 70 ? " warn" : "");
    $("budget-pct").textContent = pct.toFixed(1) + "% of daily cap";

    $("prov-cache-hit").textContent = (Number(p.cache_hit_pct) || 0).toFixed(1) + "%";
    $("prov-calls").textContent = fmtNum(p.calls_today || 0);
    $("prov-tok-in").textContent = fmtNum(p.tokens_in_today || 0);
    $("prov-tok-cache").textContent = fmtNum(p.cached_tokens_today || 0);
    $("prov-tok-out").textContent = fmtNum(p.tokens_out_today || 0);
  }

  function applyPresetToForm(preset) {
    state.selectedPreset = preset;
    document.querySelectorAll("#preset-selector .seg").forEach((el) => {
      el.classList.toggle("active", el.dataset.preset === preset);
    });
    const defs = state.provider && state.provider.presets && state.provider.presets[preset];
    if (defs && preset !== "custom") {
      $("prov-base-url").value = defs.base_url || "";
      $("prov-model").value = defs.model || "";
      $("prov-cost-in").value = defs.input_cost_per_m || 0;
      $("prov-cost-out").value = defs.output_cost_per_m || 0;
      $("prov-cost-cache").value = defs.cached_input_cost_per_m || 0;
    }
  }

  async function saveProviders(e) {
    e.preventDefault();
    const payload = {
      preset: state.selectedPreset,
      base_url: $("prov-base-url").value.trim(),
      model: $("prov-model").value.trim(),
      tier2_enabled: $("prov-tier2-enabled").checked,
      tier2_base_url: $("prov-tier2-url").value.trim(),
      tier2_model: $("prov-tier2-model").value.trim(),
      input_cost_per_m: parseFloat($("prov-cost-in").value) || 0,
      output_cost_per_m: parseFloat($("prov-cost-out").value) || 0,
      cached_input_cost_per_m: parseFloat($("prov-cost-cache").value) || 0,
    };
    const budgetRaw = $("prov-budget").value.trim();
    if (budgetRaw !== "") {
      const budgetVal = parseFloat(budgetRaw);
      if (Number.isFinite(budgetVal) && budgetVal >= 0) {
        payload.daily_budget_usd = budgetVal;
      }
    }
    const key = $("prov-api-key").value.trim();
    if (key) payload.api_key = key;
    const t2key = $("prov-tier2-key").value.trim();
    if (t2key) payload.tier2_api_key = t2key;

    try {
      const updated = await api("/api/providers", { method: "PUT", body: payload });
      state.provider = updated;
      renderProviders(updated);
      toast("Provider configuration saved", "ok");
      refreshOverview();
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function testProvider() {
    const box = $("provider-test-result");
    box.className = "status-box";
    box.textContent = "Testing connection…";
    box.classList.remove("hidden");
    try {
      const res = await api("/api/providers/test", { method: "POST" });
      if (res.ok) {
        box.className = "status-box ok";
        box.textContent = `OK · ${res.message || "connected"} (${res.latency_ms}ms)`;
      } else {
        box.className = "status-box err";
        box.textContent = `Failed · ${res.error || "connection error"} (${res.latency_ms || 0}ms)`;
      }
    } catch (err) {
      box.className = "status-box err";
      box.textContent = "Error · " + err.message;
    }
  }

  // ---- Audit ----

  async function loadAudit() {
    try {
      const list = await api("/api/audit?limit=100");
      state.audit = Array.isArray(list) ? list : [];
      renderAudit();
    } catch (_) {}
  }

  function renderAudit() {
    const tbody = $("audit-tbody");
    const list = state.audit;
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No mutating actions recorded yet.</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map((a) => {
      const canAct = a.status === "applied";
      const undoable = canAct || a.status === "confirmed";
      return `<tr>
        <td class="mono num muted">${esc(fmtAgo(a.created_at))}</td>
        <td class="mono cell-title">${esc(a.action_type)}</td>
        <td class="mono">${esc(a.target || "—")}</td>
        <td class="mono muted">${esc(a.incident_id || "—")}</td>
        <td><span class="badge ${statusClass(a.status)}">${esc(a.status)}</span></td>
        <td class="mono num" data-deadman="${canAct && a.deadman_expires_at ? esc(a.deadman_expires_at) : ""}">
          ${canAct && a.deadman_expires_at ? esc(fmtRemaining(a.deadman_expires_at)) : "—"}
        </td>
        <td class="right">
          <div class="action-group">
            ${canAct ? `<button class="btn btn-xs btn-primary" data-audit-act="confirm" data-id="${esc(a.id)}" type="button">Keep Change</button>` : ""}
            ${undoable ? `<button class="btn btn-xs btn-danger" data-audit-act="undo" data-id="${esc(a.id)}" type="button">Undo 24h</button>` : ""}
          </div>
        </td>
      </tr>`;
    }).join("");

    tbody.querySelectorAll("button[data-audit-act]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const act = btn.dataset.auditAct;
        const id = btn.dataset.id;
        try {
          await api(`/api/audit/${encodeURIComponent(id)}/${act}`, { method: "POST" });
          toast(act === "confirm" ? "Change confirmed" : "Action reverted", "ok");
          loadAudit();
        } catch (err) {
          toast(err.message, "err");
        }
      });
    });
  }

  function tickCountdowns() {
    document.querySelectorAll("[data-deadman]").forEach((el) => {
      const iso = el.dataset.deadman;
      if (!iso) return;
      el.textContent = fmtRemaining(iso);
    });
  }

  // ---- Kill Switch ----

  function setKillSwitchUI(paused) {
    state.paused = paused;
    const btn = $("killswitch-btn");
    const lbl = $("killswitch-label");
    btn.classList.toggle("paused", paused);
    lbl.textContent = paused ? "RESUME" : "STOP";
    const pill = $("paused-banner-pill");
    if (pill) pill.classList.toggle("hidden", !paused);
  }

  async function toggleKillSwitch() {
    const action = state.paused ? "resume" : "stop";
    try {
      const res = await api("/api/killswitch", { method: "POST", body: { action } });
      setKillSwitchUI(Boolean(res.paused));
      toast(res.paused ? "Kill switch engaged — agent paused" : "Agent resumed", res.paused ? "err" : "ok");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  // ---- Modals ----

  function openModal(id) { $(id).classList.remove("hidden"); }
  function closeModal(id) { $(id).classList.add("hidden"); }

  function openConfirm(title, body, cb) {
    $("confirm-title").textContent = title;
    $("confirm-body").textContent = body;
    state.confirmCallback = cb;
    openModal("modal-confirm");
  }

  // ---- Timers ----

  function startTimers() {
    stopTimers();
    state.pollTimer = setInterval(() => {
      if (state.tab === "overview") refreshOverview();
    }, 15000);
    state.countdownTimer = setInterval(tickCountdowns, 1000);
  }

  function stopTimers() {
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
    if (state.countdownTimer) { clearInterval(state.countdownTimer); state.countdownTimer = null; }
  }

  async function loadAll() {
    await refreshOverview();
    if (state.tab === "incidents") await loadIncidents();
    if (state.tab === "vulns") await loadVulns();
    if (state.tab === "nodes") await Promise.all([loadNodes(), loadTrust()]);
    if (state.tab === "providers") await loadProviders();
    if (state.tab === "audit") await loadAudit();
  }

  // ---- Event binding ----

  function bindEvents() {
    $("login-form").addEventListener("submit", handleLoginSubmit);
    $("login-theme-toggle").addEventListener("click", toggleTheme);
    $("theme-toggle").addEventListener("click", toggleTheme);
    $("logout-btn").addEventListener("click", handleLogout);
    $("killswitch-btn").addEventListener("click", toggleKillSwitch);
    $("brand-home").addEventListener("click", (e) => { e.preventDefault(); switchTab("overview"); });

    document.querySelectorAll(".tab").forEach((el) => {
      el.addEventListener("click", () => switchTab(el.dataset.tab));
    });

    // Overview actions
    $("offender-tabs").querySelectorAll(".seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.offenderKind = btn.dataset.kind;
        $("offender-tabs").querySelectorAll(".seg").forEach((b) => b.classList.toggle("active", b === btn));
        renderOffenders();
      });
    });

    $("btn-run-scan").addEventListener("click", async () => {
      try {
        await api("/api/scan", { method: "POST" });
        toast("Scan triggered", "ok");
        refreshOverview();
      } catch (err) { toast(err.message, "err"); }
    });

    $("btn-threat-hunt").addEventListener("click", async () => {
      try {
        await api("/api/hunt", { method: "POST", body: {} });
        toast("Threat hunt completed", "ok");
        loadIncidents();
        refreshOverview();
      } catch (err) { toast(err.message, "err"); }
    });

    $("btn-work-window").addEventListener("click", async () => {
      try {
        await api("/api/work", { method: "POST", body: { minutes: 30 } });
        toast("Work quiet window enabled for 30m", "ok");
        refreshOverview();
      } catch (err) { toast(err.message, "err"); }
    });

    $("btn-open-ask").addEventListener("click", () => openModal("modal-ask"));
    $("ask-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const prompt = $("ask-prompt").value.trim();
      if (!prompt) return;
      $("ask-submit").disabled = true;
      try {
        const res = await api("/api/ask", { method: "POST", body: { prompt } });
        $("ask-answer").textContent = res.answer || "(empty response)";
        $("ask-answer-wrap").classList.remove("hidden");
      } catch (err) {
        toast(err.message, "err");
      } finally {
        $("ask-submit").disabled = false;
      }
    });

    // Incidents
    $("incident-filters").querySelectorAll(".seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.incidentFilter = btn.dataset.filter;
        $("incident-filters").querySelectorAll(".seg").forEach((b) => b.classList.toggle("active", b === btn));
        loadIncidents();
      });
    });
    $("incident-search").addEventListener("input", (e) => {
      state.incidentSearch = e.target.value;
      renderIncidents();
    });
    $("btn-refresh-incidents").addEventListener("click", loadIncidents);

    // Drawer
    $("drawer-close").addEventListener("click", closeDrawer);
    $("drawer-backdrop").addEventListener("click", closeDrawer);
    document.querySelectorAll("[data-inc-action]").forEach((btn) => {
      btn.addEventListener("click", () => handleIncidentAction(btn.dataset.incAction));
    });

    // Trace
    $("trace-filters").querySelectorAll(".seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.traceFilter = btn.dataset.type;
        $("trace-filters").querySelectorAll(".seg").forEach((b) => b.classList.toggle("active", b === btn));
        renderTrace();
      });
    });
    $("btn-trace-pause").addEventListener("click", () => {
      state.tracePaused = !state.tracePaused;
      $("btn-trace-pause").textContent = state.tracePaused ? "Resume" : "Pause";
    });
    $("btn-trace-clear").addEventListener("click", () => {
      state.trace = [];
      renderTrace();
    });

    // Vulns
    $("vuln-filters").querySelectorAll(".seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.vulnStatus = btn.dataset.status;
        $("vuln-filters").querySelectorAll(".seg").forEach((b) => b.classList.toggle("active", b === btn));
        loadVulns();
      });
    });
    $("btn-vuln-scan").addEventListener("click", async () => {
      const btn = $("btn-vuln-scan");
      btn.disabled = true;
      try {
        const res = await api("/api/vulns/scan", { method: "POST" });
        toast(`Vulnerability scan finished (${res.count || 0} findings)`, "ok");
        await Promise.all([loadVulns(), refreshOverview()]);
      } catch (err) {
        toast(err.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    // Nodes & Trust
    $("btn-add-node").addEventListener("click", () => {
      $("add-node-result").classList.add("hidden");
      $("add-node-name").value = "";
      openModal("modal-add-node");
    });
    $("add-node-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = $("add-node-name").value.trim();
      if (!name) return;
      try {
        const res = await api("/api/nodes/token", { method: "POST", body: { name } });
        $("add-node-cmd").textContent = res.command || "";
        $("add-node-result").classList.remove("hidden");
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("btn-copy-join").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("add-node-cmd").textContent);
        toast("Join command copied", "ok");
      } catch (_) {
        toast("Copy failed — select manually", "err");
      }
    });

    $("trust-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        scope: $("trust-scope").value,
        match_expr: $("trust-match").value.trim(),
        ttl_days: parseInt($("trust-ttl").value, 10) || 30,
        note: $("trust-note").value.trim(),
      };
      if (!payload.match_expr) return;
      try {
        await api("/api/trust", { method: "POST", body: payload });
        $("trust-match").value = "";
        $("trust-note").value = "";
        toast("Trust rule created", "ok");
        loadTrust();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    // Providers
    $("preset-selector").querySelectorAll(".seg").forEach((btn) => {
      btn.addEventListener("click", () => applyPresetToForm(btn.dataset.preset));
    });
    $("provider-form").addEventListener("submit", saveProviders);
    $("btn-test-provider").addEventListener("click", testProvider);

    // Audit
    $("btn-refresh-audit").addEventListener("click", loadAudit);

    // Modals close
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
    });
    $("confirm-proceed").addEventListener("click", async () => {
      const cb = state.confirmCallback;
      state.confirmCallback = null;
      closeModal("modal-confirm");
      if (cb) await cb();
    });
  }

  // ---- Boot ----

  async function boot() {
    initTheme();
    bindEvents();

    const hash = (location.hash || "").replace(/^#/, "");
    if (["overview", "incidents", "trace", "vulns", "nodes", "providers", "audit"].includes(hash)) {
      state.tab = hash;
      switchTab(hash);
    }

    try {
      const ov = await api("/api/overview");
      state.overview = ov;
      if (ov && ov.theme && !localStorage.getItem("vigil_theme")) {
        applyTheme(ov.theme);
      }
      showApp();
      await loadAll();
    } catch (_) {
      showLogin();
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
