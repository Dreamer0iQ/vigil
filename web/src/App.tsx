import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Code,
  Container,
  Group,
  Modal,
  Paper,
  PasswordInput,
  SegmentedControl,
  Stack,
  Tabs,
  Text,
  TextInput,
  Textarea,
  useMantineColorScheme,
} from "@mantine/core";
import {
  Bug,
  Check,
  Copy,
  GearSix,
  Graph,
  HardDrives,
  Moon,
  PlayCircle,
  ShieldWarning,
  SignOut,
  SquaresFour,
  StopCircle,
  Sun,
} from "@phosphor-icons/react";
import { api, ApiError, SSE_EVENTS } from "./api";
import { SentinelLogo } from "./components/SentinelLogo";
import { OverviewView } from "./views/OverviewView";
import { GraphView } from "./views/GraphView";
import { IncidentsView } from "./views/IncidentsView";
import { TraceView } from "./views/TraceView";
import { isActionableVuln, VulnFinding, VulnsView } from "./views/VulnsView";
import { NodesView } from "./views/NodesView";
import { ProvidersView } from "./views/ProvidersView";
import { AuditView } from "./views/AuditView";

type SettingsSubTab = "providers" | "audit" | "trace";

const VALID_TABS = new Set(["overview", "graph", "incidents", "vulns", "nodes", "settings"]);
const VALID_SETTINGS_TABS = new Set<SettingsSubTab>(["providers", "audit", "trace"]);

interface ParsedHashRoute {
  tab: string;
  nodeId: string | null;
  settingsTab: SettingsSubTab;
  incidentId: string | null;
}

function parseUrlHash(rawHash: string): ParsedHashRoute {
  const cleaned = rawHash.replace(/^#\/?/, "").trim();
  if (!cleaned) {
    return { tab: "overview", nodeId: null, settingsTab: "providers", incidentId: null };
  }
  const slashIdx = cleaned.indexOf("/");
  if (slashIdx > 0) {
    const head = cleaned.slice(0, slashIdx).toLowerCase();
    const rest = cleaned.slice(slashIdx + 1).trim();
    if (head === "graph" && rest) {
      let decoded = rest;
      try {
        decoded = decodeURIComponent(rest);
      } catch {
        // keep raw segment
      }
      return { tab: "graph", nodeId: decoded, settingsTab: "providers", incidentId: null };
    }
    if (head === "settings") {
      const sub = rest.toLowerCase() as SettingsSubTab;
      const validSub: SettingsSubTab = VALID_SETTINGS_TABS.has(sub) ? sub : "providers";
      return { tab: "settings", nodeId: null, settingsTab: validSub, incidentId: null };
    }
    if (head === "incidents" && rest) {
      let decoded = rest;
      try {
        decoded = decodeURIComponent(rest);
      } catch {
        // keep raw segment
      }
      return { tab: "incidents", nodeId: null, settingsTab: "providers", incidentId: decoded };
    }
    if (VALID_TABS.has(head)) {
      return { tab: head, nodeId: null, settingsTab: "providers", incidentId: null };
    }
    return { tab: "overview", nodeId: null, settingsTab: "providers", incidentId: null };
  }
  const lower = cleaned.toLowerCase();
  if (VALID_TABS.has(lower)) {
    return { tab: lower, nodeId: null, settingsTab: "providers", incidentId: null };
  }
  return { tab: "overview", nodeId: null, settingsTab: "providers", incidentId: null };
}

function buildUrlHash(
  tab: string,
  opts?: { nodeId?: string | null; settingsTab?: SettingsSubTab; incidentId?: string | null }
): string {
  const safeTab = VALID_TABS.has(tab) ? tab : "overview";
  if (safeTab === "graph" && opts?.nodeId) {
    return `#graph/${encodeURIComponent(opts.nodeId)}`;
  }
  if (safeTab === "settings") {
    const sub = opts?.settingsTab && VALID_SETTINGS_TABS.has(opts.settingsTab) ? opts.settingsTab : "providers";
    return `#settings/${sub}`;
  }
  if (safeTab === "incidents" && opts?.incidentId) {
    return `#incidents/${encodeURIComponent(opts.incidentId)}`;
  }
  return `#${safeTab}`;
}

function formatTabCount(n: number): string {
  if (n > 99) return "99+";
  return String(n);
}

export function App() {
  const initialRoute = useMemo(() => parseUrlHash(window.location.hash), []);
  const { colorScheme, toggleColorScheme } = useMantineColorScheme();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [loginToken, setLoginToken] = useState("");
  const [loginError, setLoginError] = useState("");
  const [tab, setTab] = useState(initialRoute.tab);
  const [settingsTab, setSettingsTab] = useState<SettingsSubTab>(initialRoute.settingsTab);
  const [toastMsg, setToastMsg] = useState<{ text: string; kind: "ok" | "err" } | null>(null);

  const [overview, setOverview] = useState<any>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [history, setHistory] = useState<any[]>([]);
  const [ports, setPorts] = useState<any[]>([]);
  const [services, setServices] = useState<any[]>([]);

  const [graphOverview, setGraphOverview] = useState<any>(null);
  const [selectedGraphNode, setSelectedGraphNode] = useState<string | null>(initialRoute.nodeId);
  const [graphDetail, setGraphDetail] = useState<any>(null);

  const [incidents, setIncidents] = useState<any[]>([]);
  const [incidentsLoaded, setIncidentsLoaded] = useState(false);
  const [incidentFilter, setIncidentFilter] = useState("all");
  const [activeIncidentId, setActiveIncidentId] = useState<string | null>(initialRoute.incidentId);
  const [activeIncidentDetail, setActiveIncidentDetail] = useState<any>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [trace, setTrace] = useState<any[]>([]);
  const [tracePaused, setTracePaused] = useState(false);
  const tracePausedRef = useRef(false);
  tracePausedRef.current = tracePaused;
  const [sseState, setSseState] = useState<"connecting" | "live" | "down">("connecting");

  const [vulns, setVulns] = useState<VulnFinding[]>([]);
  const [vulnsLoaded, setVulnsLoaded] = useState(false);
  const [vulnScanning, setVulnScanning] = useState(false);

  const [nodes, setNodes] = useState<any[]>([]);
  const [nodesLoaded, setNodesLoaded] = useState(false);
  const [trustRules, setTrustRules] = useState<any[]>([]);
  const [provider, setProvider] = useState<any>(null);
  const [providersLoaded, setProvidersLoaded] = useState(false);
  const [testingLLM, setTestingLLM] = useState(false);
  const [audit, setAudit] = useState<any[]>([]);
  const [auditLoaded, setAuditLoaded] = useState(false);
  const [paused, setPaused] = useState(false);

  // Modals
  const [askOpen, setAskOpen] = useState(false);
  const [askPrompt, setAskPrompt] = useState("");
  const [askAnswer, setAskAnswer] = useState("");
  const [askLoading, setAskLoading] = useState(false);

  const [addNodeOpen, setAddNodeOpen] = useState(false);
  const [newNodeName, setNewNodeName] = useState("");
  const [newNodeCmd, setNewNodeCmd] = useState("");
  const [newNodeWarning, setNewNodeWarning] = useState("");
  const [copiedNodeCmd, setCopiedNodeCmd] = useState(false);

  const [addTrustOpen, setAddTrustOpen] = useState(false);
  const [trustScope, setTrustScope] = useState("port");
  const [trustMatch, setTrustMatch] = useState("");
  const [trustNote, setTrustNote] = useState("");

  const [confirmState, setConfirmState] = useState<{
    title: string;
    body: string;
    confirmLabel?: string;
    danger?: boolean;
    onConfirm: () => Promise<void>;
  } | null>(null);

  const toast = useCallback((text: string, kind: "ok" | "err" = "ok") => {
    setToastMsg({ text, kind });
    setTimeout(() => setToastMsg((cur) => (cur?.text === text ? null : cur)), 3200);
  }, []);

  const handleApiError = useCallback(
    (err: any, fallback = "Request failed") => {
      if (err instanceof ApiError && err.status === 401) {
        setAuthed(false);
        return;
      }
      toast(err?.message || fallback, "err");
    },
    [toast]
  );

  const loadOverview = useCallback(async () => {
    try {
      const [ov, hist, ps, sv] = await Promise.all([
        api("/api/overview"),
        api("/api/metrics/history?limit=48"),
        api("/api/ports"),
        api("/api/services"),
      ]);
      setOverview(ov);
      setPaused(Boolean(ov?.paused));
      setHistory(Array.isArray(hist) ? hist : []);
      setPorts(Array.isArray(ps) ? ps : []);
      setServices(Array.isArray(sv) ? sv : []);
      setOverviewLoading(false);
      setAuthed(true);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthed(false);
      } else if (authed) {
        setOverviewLoading(false);
        handleApiError(err, "Failed to load overview");
      }
    }
  }, [authed, handleApiError]);

  const loadGraph = useCallback(
    async (nodeId?: string | null) => {
      try {
        const ov = await api("/api/graph");
        setGraphOverview(ov);
        const target = nodeId !== undefined ? nodeId : selectedGraphNode;
        if (target) {
          const det = await api(`/api/graph/${encodeURIComponent(target)}`);
          setGraphDetail(det);
        } else {
          setGraphDetail(null);
        }
      } catch (err) {
        handleApiError(err, "Failed to load graph");
      }
    },
    [selectedGraphNode, handleApiError]
  );

  const loadIncidents = useCallback(
    async (f?: string) => {
      try {
        const useFilter = f ?? incidentFilter;
        const qs = useFilter && useFilter !== "all" ? `?filter=${encodeURIComponent(useFilter)}` : "";
        const list = await api(`/api/incidents${qs}`);
        setIncidents(Array.isArray(list) ? list : []);
        setIncidentsLoaded(true);
      } catch (err) {
        handleApiError(err, "Failed to load incidents");
      }
    },
    [incidentFilter, handleApiError]
  );

  const loadVulns = useCallback(async () => {
    try {
      const list = await api("/api/vulns");
      setVulns(Array.isArray(list) ? list : []);
      setVulnsLoaded(true);
    } catch (err) {
      handleApiError(err, "Failed to load vulnerabilities");
    }
  }, [handleApiError]);

  const loadNodesAndTrust = useCallback(async () => {
    try {
      const [ns, ts] = await Promise.all([api("/api/nodes"), api("/api/trust")]);
      setNodes(Array.isArray(ns) ? ns : []);
      setTrustRules(Array.isArray(ts) ? ts : []);
    } catch (err) {
      handleApiError(err, "Failed to load nodes and trust rules");
    } finally {
      setNodesLoaded(true);
    }
  }, [handleApiError]);

  const loadProviders = useCallback(async () => {
    try {
      setProvider(await api("/api/providers"));
    } catch (err) {
      handleApiError(err, "Failed to load provider settings");
    } finally {
      setProvidersLoaded(true);
    }
  }, [handleApiError]);

  const loadAudit = useCallback(async () => {
    try {
      const list = await api("/api/audit?limit=100");
      setAudit(Array.isArray(list) ? list : []);
    } catch (err) {
      handleApiError(err, "Failed to load audit log");
    } finally {
      setAuditLoaded(true);
    }
  }, [handleApiError]);

  const openIncident = useCallback(
    async (id: string, syncHash = true) => {
      try {
        const det = await api(`/api/incidents/${encodeURIComponent(id)}`);
        setActiveIncidentDetail(det);
        setActiveIncidentId(id);
        setDrawerOpen(true);
        if (syncHash) {
          const targetHash = buildUrlHash("incidents", { incidentId: id });
          if (window.location.hash !== targetHash) {
            window.location.hash = targetHash;
          }
        }
      } catch (err) {
        handleApiError(err, "Failed to load incident");
      }
    },
    [handleApiError]
  );

  const closeIncidentDrawer = useCallback(() => {
    setDrawerOpen(false);
    setActiveIncidentId(null);
    if (window.location.hash.startsWith("#incidents/")) {
      window.location.hash = "#incidents";
    }
  }, []);

  // Refs for stable SSE subscription (never reconnect on tab switch / node click / filter change)
  const tabRef = useRef(tab);
  tabRef.current = tab;
  const loadersRef = useRef({
    loadGraph,
    loadIncidents,
    loadNodesAndTrust,
    loadOverview,
    loadVulns,
  });
  loadersRef.current = {
    loadGraph,
    loadIncidents,
    loadNodesAndTrust,
    loadOverview,
    loadVulns,
  };

  // Initial auth check + tab loading
  useEffect(() => {
    loadOverview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!authed) return;
    if (tab === "overview") loadOverview();
    if (tab === "graph") loadGraph();
    if (tab === "incidents") loadIncidents();
    if (tab === "vulns") loadVulns();
    if (tab === "nodes") loadNodesAndTrust();
    if (tab === "settings") {
      if (settingsTab === "providers") loadProviders();
      if (settingsTab === "audit") loadAudit();
    }
  }, [
    authed,
    tab,
    settingsTab,
    loadOverview,
    loadGraph,
    loadIncidents,
    loadVulns,
    loadNodesAndTrust,
    loadProviders,
    loadAudit,
  ]);

  // Open deep-linked incident drawer (#incidents/<id>) once authenticated
  useEffect(() => {
    if (!authed || tab !== "incidents" || !activeIncidentId) return;
    const loadedId = activeIncidentDetail?.incident?.id || activeIncidentDetail?.id;
    if (drawerOpen && loadedId === activeIncidentId) return;
    void openIncident(activeIncidentId, false);
  }, [authed, tab, activeIncidentId, drawerOpen, activeIncidentDetail, openIncident]);

  // Live SSE subscription — depends ONLY on [authed]
  useEffect(() => {
    if (!authed) return;
    setSseState("connecting");
    const es = new EventSource("/api/stream", { withCredentials: true });
    es.onopen = () => setSseState("live");
    es.onerror = () => setSseState("down");
    const onEv = (type: string) => (e: MessageEvent) => {
      if (type === "ready") {
        setSseState("live");
        return;
      }
      let parsed: any = e.data;
      try { parsed = JSON.parse(e.data); } catch {}
      if (!tracePausedRef.current) {
        const entry =
          parsed && typeof parsed === "object"
            ? { ...parsed, type: parsed.type || type, ts: parsed.ts || new Date().toISOString() }
            : { type, payload: parsed, ts: new Date().toISOString() };
        setTrace((prev) => [entry, ...prev].slice(0, 250));
      }
      const curTab = tabRef.current;
      const loaders = loadersRef.current;
      if (
        type === "incident" ||
        type === "incident_created" ||
        type === "incident_updated" ||
        type === "node_online" ||
        type === "node_offline" ||
        type === "node_repinned"
      ) {
        if (curTab === "graph") void loaders.loadGraph();
        if (curTab === "incidents") void loaders.loadIncidents();
        if (curTab === "nodes") void loaders.loadNodesAndTrust();
        void loaders.loadOverview();
      } else if (type === "vuln" || type === "vuln_scan") {
        if (curTab === "vulns") void loaders.loadVulns();
        void loaders.loadOverview();
      }
    };
    SSE_EVENTS.forEach((ev) => es.addEventListener(ev, onEv(ev)));
    return () => es.close();
  }, [authed]);

  // Subtle deduplicated/actionable tab counters (never screaming 1258)
  const incidentTabCount = useMemo(() => {
    if (incidentsLoaded && incidentFilter === "all") {
      const uniqueOpen = new Set<string>();
      for (const inc of incidents) {
        if (inc.status === "open" || inc.status === "resolving") {
          uniqueOpen.add(`${inc.node_id || "local"}||${inc.title || ""}||${inc.status || ""}`);
        }
      }
      return uniqueOpen.size;
    }
    return Number(overview?.active_incidents) || 0;
  }, [incidents, incidentsLoaded, incidentFilter, overview]);

  const actionableVulnCount = useMemo(() => {
    if (vulnsLoaded) {
      return vulns.reduce((acc, v) => acc + (isActionableVuln(v) ? 1 : 0), 0);
    }
    if (typeof overview?.actionable_vulns === "number") {
      return overview.actionable_vulns;
    }
    return Number(overview?.kev_vulns) || 0;
  }, [vulns, vulnsLoaded, overview]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError("");
    try {
      await api("/api/login", { method: "POST", body: { token: loginToken.trim() } });
      setLoginToken("");
      setOverviewLoading(true);
      setAuthed(true);
      await loadOverview();
    } catch (err: any) {
      setLoginError(err.message || "Invalid token");
    }
  };

  const handleLogout = async () => {
    try { await api("/api/logout", { method: "POST" }); } catch {}
    setOverview(null);
    setOverviewLoading(true);
    setAuthed(false);
  };

  const handleKillSwitch = async () => {
    try {
      const res = await api("/api/killswitch", { method: "POST", body: { action: paused ? "resume" : "stop" } });
      setPaused(Boolean(res.paused));
      toast(res.paused ? "Agent paused" : "Agent resumed", res.paused ? "err" : "ok");
    } catch (err) {
      handleApiError(err, "Kill switch failed");
    }
  };

  const handleIncidentAction = async (action: string, inc: any) => {
    if (action === "firewall_lock" || action === "snap_off") {
      const nodeId = inc.node_id || overview?.node_name || "local";
      setConfirmState({
        title: action === "snap_off" ? "Snapshot + Power Off" : "Cloud Firewall Lock",
        body: `Execute ${action} on node ${nodeId} via out-of-band cloud controller?`,
        danger: true,
        onConfirm: async () => {
          await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action } });
          toast(`${action} sent to ${nodeId}`, "ok");
        },
      });
      return;
    }
    try {
      if (action === "trust") {
        await api(`/api/incidents/${encodeURIComponent(inc.id)}/trust`, {
          method: "POST",
          body: { ttl_days: 30, note: "trusted from UI" },
        });
        toast("Added 30d trust rule", "ok");
      } else if (action === "mute") {
        await api(`/api/incidents/${encodeURIComponent(inc.id)}/mute`, { method: "POST", body: { hours: 24 } });
        toast("Incident muted for 24h", "ok");
      } else {
        await api(`/api/incidents/${encodeURIComponent(inc.id)}/resolve`, { method: "POST", body: { action } });
        toast(`Executed ${action}`, "ok");
      }
      await Promise.all([loadIncidents(), loadOverview()]);
      if (drawerOpen) await openIncident(inc.id);
      if (tab === "graph") await loadGraph();
    } catch (err) {
      handleApiError(err, `Action ${action} failed`);
    }
  };

  const navigateRoute = useCallback(
    (
      nextTab: string,
      opts?: { nodeId?: string | null; settingsTab?: SettingsSubTab; incidentId?: string | null }
    ) => {
      const safeTab = VALID_TABS.has(nextTab) ? nextTab : "overview";
      setTab(safeTab);
      if (safeTab === "graph" && opts?.nodeId !== undefined) {
        setSelectedGraphNode(opts.nodeId);
        setGraphDetail(null);
      }
      if (safeTab === "settings" && opts?.settingsTab) {
        setSettingsTab(opts.settingsTab);
      }
      if (safeTab === "incidents") {
        if (opts?.incidentId !== undefined) {
          setActiveIncidentId(opts.incidentId);
          if (!opts.incidentId) setDrawerOpen(false);
        }
      } else {
        setDrawerOpen(false);
        setActiveIncidentId(null);
      }
      const targetHash = buildUrlHash(safeTab, {
        nodeId: safeTab === "graph" ? (opts?.nodeId !== undefined ? opts.nodeId : selectedGraphNode) : null,
        settingsTab: safeTab === "settings" ? (opts?.settingsTab ?? settingsTab) : undefined,
        incidentId: safeTab === "incidents" ? (opts?.incidentId !== undefined ? opts.incidentId : activeIncidentId) : null,
      });
      if (window.location.hash !== targetHash) {
        window.location.hash = targetHash;
      }
    },
    [selectedGraphNode, settingsTab, activeIncidentId]
  );

  useEffect(() => {
    if (!window.location.hash) {
      window.history.replaceState(
        null,
        "",
        buildUrlHash(tab, { nodeId: selectedGraphNode, settingsTab, incidentId: activeIncidentId })
      );
    }
    const onHashChange = () => {
      const parsed = parseUrlHash(window.location.hash);
      setTab(parsed.tab);
      setSelectedGraphNode((prev) => {
        if (prev !== parsed.nodeId) {
          setGraphDetail(null);
        }
        return parsed.nodeId;
      });
      if (parsed.tab === "settings") {
        setSettingsTab(parsed.settingsTab);
      }
      if (parsed.tab === "incidents") {
        setActiveIncidentId(parsed.incidentId);
        if (!parsed.incidentId) {
          setDrawerOpen(false);
        }
      } else {
        setDrawerOpen(false);
        setActiveIncidentId(null);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectGraphNode = async (id: string | null) => {
    setSelectedGraphNode(id);
    setGraphDetail(null);
    const targetHash = buildUrlHash("graph", { nodeId: id });
    if (window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
  };

  if (authed === null) {
    return (
      <div className="vigil-login-wrap">
        <SentinelLogo size={36} />
      </div>
    );
  }

  if (!authed) {
    return (
      <div className="vigil-login-wrap">
        <Paper p="xl" w={360} style={{ maxWidth: "100%" }}>
          <form onSubmit={handleLogin}>
            <Stack gap="md">
              <Group justify="space-between">
                <Group gap="xs">
                  <SentinelLogo size={26} />
                  <Text size="lg" fw={600} style={{ letterSpacing: "-0.02em" }}>vigil</Text>
                </Group>
                <ActionIcon variant="subtle" color="gray" size="md" onClick={toggleColorScheme} title="Toggle theme">
                  {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
                </ActionIcon>
              </Group>
              <Text size="xs" c="dimmed">Autonomous server defense &amp; incident telemetry.</Text>
              <PasswordInput
                label="Access Token"
                placeholder="Enter dashboard token"
                value={loginToken}
                onChange={(e) => setLoginToken(e.currentTarget.value)}
                required
                autoFocus
                error={loginError || undefined}
                classNames={{ input: "mono" }}
              />
              <Button type="submit" fullWidth variant="filled" className="vigil-btn-primary">
                Sign in
              </Button>
            </Stack>
          </form>
        </Paper>
      </div>
    );
  }

  const sseColor = sseState === "live" ? "var(--vigil-ok)" : sseState === "down" ? "var(--vigil-crit)" : "var(--vigil-warn)";

  return (
    <div style={{ minHeight: "100vh", background: "var(--vigil-canvas)" }}>
      {/* Topbar */}
      <header className="vigil-topbar">
        <Container size="xl" py={10}>
          <Group justify="space-between" wrap="nowrap" gap="xs">
            <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
              <SentinelLogo size={20} />
              <Text fw={600} size="sm" style={{ letterSpacing: "-0.02em" }}>vigil</Text>
              <Text size="sm" c="dimmed">/</Text>
              <Text size="xs" className="mono" c="dimmed" truncate>{overview?.node_name || "local"}</Text>
              <Text size="xs" c="dimmed" visibleFrom="xs">· {overview?.role || "solo"}</Text>
              {overview?.deploy_phase && overview.deploy_phase !== "normal" && (
                <Badge variant="light" color="yellow">{overview.deploy_phase}</Badge>
              )}
            </Group>

            <Group gap="xs" wrap="nowrap">
              <Group gap={6} visibleFrom="sm" mr={4}>
                <span className="vigil-status-dot" style={{ background: sseColor }} />
                <Text size="xs" c="dimmed">
                  {sseState === "live" ? "Live" : sseState === "down" ? "Offline" : "Connecting"}
                </Text>
              </Group>
              <Button
                variant={paused ? "filled" : "subtle"}
                color={paused ? "red" : "gray"}
                leftSection={paused ? <PlayCircle size={14} /> : <StopCircle size={14} />}
                onClick={handleKillSwitch}
              >
                {paused ? "Resume" : "Pause"}
              </Button>
              <ActionIcon variant="subtle" color="gray" size="md" onClick={toggleColorScheme} title="Toggle theme">
                {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              </ActionIcon>
              <ActionIcon variant="subtle" color="gray" size="md" onClick={handleLogout} title="Sign out">
                <SignOut size={15} />
              </ActionIcon>
            </Group>
          </Group>
        </Container>
      </header>

      {/* 6 clean top-level tabs */}
      <Tabs value={tab} onChange={(v) => navigateRoute(v || "overview")}>
        <div className="vigil-tabbar">
          <Container size="xl">
            <Tabs.List>
              <Tabs.Tab value="overview" leftSection={<SquaresFour size={14} />}>
                Overview
              </Tabs.Tab>
              <Tabs.Tab value="graph" leftSection={<Graph size={14} />}>
                Graph
              </Tabs.Tab>
              <Tabs.Tab
                value="incidents"
                leftSection={<ShieldWarning size={14} />}
                rightSection={
                  incidentTabCount > 0 ? (
                    <span
                      className="vigil-tab-count"
                      data-tone={(overview?.critical_incidents || 0) > 0 ? "crit" : undefined}
                    >
                      {formatTabCount(incidentTabCount)}
                    </span>
                  ) : null
                }
              >
                Incidents
              </Tabs.Tab>
              <Tabs.Tab
                value="vulns"
                leftSection={<Bug size={14} />}
                rightSection={
                  actionableVulnCount > 0 ? (
                    <span className="vigil-tab-count" data-tone="warn">
                      {formatTabCount(actionableVulnCount)}
                    </span>
                  ) : null
                }
              >
                Vulnerabilities
              </Tabs.Tab>
              <Tabs.Tab value="nodes" leftSection={<HardDrives size={14} />}>
                Nodes
              </Tabs.Tab>
              <Tabs.Tab value="settings" leftSection={<GearSix size={14} />}>
                Settings
              </Tabs.Tab>
            </Tabs.List>
          </Container>
        </div>

        <Container size="xl" py="lg">
          <Tabs.Panel value="overview">
            <OverviewView
              overview={overview}
              history={history}
              ports={ports}
              services={services}
              loading={overviewLoading}
              onScan={async () => {
                try {
                  await api("/api/scan", { method: "POST" });
                  toast("Scan triggered", "ok");
                  await loadOverview();
                } catch (err) {
                  handleApiError(err, "Scan failed");
                }
              }}
              onHunt={async () => {
                try {
                  await api("/api/hunt", { method: "POST", body: {} });
                  toast("Threat hunt finished", "ok");
                  await Promise.all([loadOverview(), loadIncidents()]);
                } catch (err) {
                  handleApiError(err, "Threat hunt failed");
                }
              }}
              onWork={async () => {
                try {
                  await api("/api/work", { method: "POST", body: { minutes: 30 } });
                  toast("Quiet window enabled (30m)", "ok");
                  await loadOverview();
                } catch (err) {
                  handleApiError(err, "Failed to enable quiet window");
                }
              }}
              onAsk={() => {
                setAskAnswer("");
                setAskOpen(true);
              }}
              onOpenGraph={() => navigateRoute("graph")}
              onOpenIncidents={() => navigateRoute("incidents")}
              onOpenVulns={() => navigateRoute("vulns")}
            />
          </Tabs.Panel>

          <Tabs.Panel value="graph" keepMounted={false}>
            <GraphView
              overview={graphOverview}
              nodeDetail={graphDetail}
              selectedNodeId={selectedGraphNode}
              onSelectNode={handleSelectGraphNode}
              onRefresh={() => loadGraph()}
              onOpenIncident={(id) => {
                navigateRoute("incidents", { incidentId: id });
                void openIncident(id, true);
              }}
              onUndoAction={async (id) => {
                try {
                  await api(`/api/audit/${encodeURIComponent(id)}/undo`, { method: "POST" });
                  toast("Action reverted", "ok");
                  await loadGraph();
                } catch (err) {
                  handleApiError(err, "Failed to revert action");
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="incidents">
            <IncidentsView
              incidents={incidents}
              loading={!incidentsLoaded}
              filter={incidentFilter}
              onFilterChange={(f) => {
                setIncidentFilter(f);
                loadIncidents(f);
              }}
              onRefresh={() => loadIncidents()}
              activeDetail={activeIncidentDetail}
              drawerOpen={drawerOpen}
              onOpenIncident={(id) => openIncident(id, true)}
              onCloseDrawer={closeIncidentDrawer}
              onAction={handleIncidentAction}
            />
          </Tabs.Panel>

          <Tabs.Panel value="vulns">
            <VulnsView
              vulns={vulns}
              loading={!vulnsLoaded}
              scanning={vulnScanning}
              onScan={async () => {
                setVulnScanning(true);
                try {
                  const res = await api("/api/vulns/scan", { method: "POST" });
                  toast(`Scan complete (${res.count || 0} findings)`, "ok");
                  await Promise.all([loadVulns(), loadOverview()]);
                } catch (err) {
                  handleApiError(err, "Vulnerability scan failed");
                } finally {
                  setVulnScanning(false);
                }
              }}
              onAction={async (id, act) => {
                try {
                  await api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" });
                  const past =
                    act === "accept"
                      ? "Vulnerability accepted"
                      : act === "quarantine"
                      ? "Vulnerability quarantined"
                      : "Vulnerability restored";
                  toast(past, "ok");
                  await Promise.all([loadVulns(), loadOverview()]);
                } catch (err) {
                  handleApiError(err, "Vulnerability update failed");
                }
              }}
              onBulkAction={async (ids, act) => {
                let completed = 0;
                try {
                  for (let i = 0; i < ids.length; i += 6) {
                    const chunk = ids.slice(i, i + 6);
                    await Promise.all(
                      chunk.map((id) =>
                        api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" })
                      )
                    );
                    completed += chunk.length;
                  }
                  toast(`Updated ${completed} ${completed === 1 ? "finding" : "findings"}`, "ok");
                } catch (err) {
                  handleApiError(err, "Bulk vulnerability update failed");
                } finally {
                  await Promise.all([loadVulns(), loadOverview()]);
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="nodes">
            <NodesView
              nodes={nodes}
              trustRules={trustRules}
              loading={!nodesLoaded}
              onAddNode={() => {
                setNewNodeName("");
                setNewNodeCmd("");
                setNewNodeWarning("");
                setCopiedNodeCmd(false);
                setAddNodeOpen(true);
              }}
              onRepinNode={(nodeId) => {
                setConfirmState({
                  title: "Re-pin Node Binary",
                  body: `Accept the next binary hash for node ${nodeId} and clear tamper alerts? Use this only after a planned upgrade.`,
                  confirmLabel: "Re-pin",
                  danger: false,
                  onConfirm: async () => {
                    await api(`/api/nodes/${encodeURIComponent(nodeId)}/repin`, { method: "POST", body: {} });
                    toast(`Re-pinned ${nodeId}`, "ok");
                    await Promise.all([loadNodesAndTrust(), loadOverview()]);
                  },
                });
              }}
              onCloudAction={(nodeId, action) => {
                setConfirmState({
                  title: action === "snap_off" ? "Snapshot + Power Off" : "Cloud Firewall Lock",
                  body: `Execute ${action} on node ${nodeId} via out-of-band cloud API?`,
                  danger: true,
                  onConfirm: async () => {
                    await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action } });
                    toast(`${action} dispatched to ${nodeId}`, "ok");
                  },
                });
              }}
              onOpenInGraph={(nodeId) => {
                navigateRoute("graph", { nodeId });
              }}
              onAddTrust={() => {
                setTrustMatch("");
                setTrustNote("");
                setAddTrustOpen(true);
              }}
              onDeleteTrust={async (id) => {
                try {
                  await api(`/api/trust/${encodeURIComponent(id)}`, { method: "DELETE" });
                  toast("Trust rule removed", "ok");
                  await loadNodesAndTrust();
                } catch (err) {
                  handleApiError(err, "Failed to delete trust rule");
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="settings">
            <Stack gap="md">
              <Group justify="space-between" wrap="wrap" gap="sm">
                <SegmentedControl
                  value={settingsTab}
                  onChange={(v) => {
                    const next = (v as SettingsSubTab) || "providers";
                    navigateRoute("settings", { settingsTab: next });
                  }}
                  data={[
                    { label: "Providers & Budget", value: "providers" },
                    { label: "Audit", value: "audit" },
                    { label: "Live Trace", value: "trace" },
                  ]}
                />
              </Group>

              {settingsTab === "providers" && (
                <ProvidersView
                  provider={provider}
                  loading={!providersLoaded}
                  testing={testingLLM}
                  onSave={async (payload) => {
                    try {
                      const res = await api("/api/providers", { method: "PUT", body: payload });
                      setProvider(res);
                      toast("Provider settings saved", "ok");
                    } catch (err) {
                      handleApiError(err, "Failed to save provider settings");
                    }
                  }}
                  onTest={async () => {
                    setTestingLLM(true);
                    try {
                      const res = await api("/api/providers/test", { method: "POST" });
                      toast(
                        res.message || res.error || (res.ok ? "Connection OK" : "Test failed"),
                        res.ok ? "ok" : "err"
                      );
                    } catch (err) {
                      handleApiError(err, "Connection test failed");
                    } finally {
                      setTestingLLM(false);
                    }
                  }}
                />
              )}

              {settingsTab === "audit" && (
                <AuditView
                  actions={audit}
                  loading={!auditLoaded}
                  onConfirm={async (id) => {
                    try {
                      await api(`/api/audit/${encodeURIComponent(id)}/confirm`, { method: "POST" });
                      toast("Change confirmed", "ok");
                      await loadAudit();
                    } catch (err) {
                      handleApiError(err, "Failed to confirm change");
                    }
                  }}
                  onUndo={async (id) => {
                    try {
                      await api(`/api/audit/${encodeURIComponent(id)}/undo`, { method: "POST" });
                      toast("Action reverted", "ok");
                      await loadAudit();
                    } catch (err) {
                      handleApiError(err, "Failed to revert action");
                    }
                  }}
                />
              )}

              {settingsTab === "trace" && (
                <TraceView
                  events={trace}
                  paused={tracePaused}
                  onTogglePause={() => setTracePaused((p) => !p)}
                  onClear={() => setTrace([])}
                />
              )}
            </Stack>
          </Tabs.Panel>
        </Container>
      </Tabs>

      {/* Ask Modal */}
      <Modal opened={askOpen} onClose={() => setAskOpen(false)} title="Ask vigil (read-only)">
        <Stack gap="sm">
          <Textarea
            placeholder="Why did RAM spike? What owns port 1080?"
            minRows={3}
            value={askPrompt}
            onChange={(e) => setAskPrompt(e.currentTarget.value)}
          />
          {askAnswer && <pre className="vigil-code-block">{askAnswer}</pre>}
          <Group justify="flex-end">
            <Button
              variant="filled"
              className="vigil-btn-primary"
              loading={askLoading}
              onClick={async () => {
                if (!askPrompt.trim()) return;
                setAskLoading(true);
                try {
                  const res = await api("/api/ask", { method: "POST", body: { prompt: askPrompt.trim() } });
                  setAskAnswer(res.answer || "(empty response)");
                } catch (err) {
                  handleApiError(err, "Ask failed");
                } finally {
                  setAskLoading(false);
                }
              }}
            >
              Ask
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Add Node Modal */}
      <Modal
        opened={addNodeOpen}
        onClose={() => {
          setAddNodeOpen(false);
          setNewNodeWarning("");
          setCopiedNodeCmd(false);
        }}
        title="Enroll Remote Node"
      >
        <Stack gap="sm">
          <TextInput
            label="Node Name"
            placeholder="vps-edge-01"
            value={newNodeName}
            onChange={(e) => setNewNodeName(e.currentTarget.value)}
            classNames={{ input: "mono" }}
          />
          {newNodeWarning && (
            <Text size="xs" style={{ color: "var(--vigil-warn)" }}>
              {newNodeWarning}
            </Text>
          )}
          {newNodeCmd && (
            <>
              <Group justify="space-between" align="center">
                <Text size="xs" c="dimmed">Run on the remote server (15m one-time token):</Text>
                <Button
                  size="xs"
                  variant="default"
                  leftSection={copiedNodeCmd ? <Check size={13} /> : <Copy size={13} />}
                  onClick={async () => {
                    try {
                      if (navigator.clipboard?.writeText) {
                        await navigator.clipboard.writeText(newNodeCmd);
                      } else {
                        const ta = document.createElement("textarea");
                        ta.value = newNodeCmd;
                        ta.style.position = "fixed";
                        ta.style.opacity = "0";
                        document.body.appendChild(ta);
                        ta.select();
                        document.execCommand("copy");
                        document.body.removeChild(ta);
                      }
                      setCopiedNodeCmd(true);
                      toast("Join command copied", "ok");
                      setTimeout(() => setCopiedNodeCmd(false), 2000);
                    } catch {
                      toast("Failed to copy join command", "err");
                    }
                  }}
                >
                  {copiedNodeCmd ? "Copied" : "Copy"}
                </Button>
              </Group>
              <Code block>{newNodeCmd}</Code>
            </>
          )}
          <Group justify="flex-end">
            <Button
              variant="filled"
              className="vigil-btn-primary"
              onClick={async () => {
                if (!newNodeName.trim()) return;
                try {
                  const res = await api("/api/nodes/token", { method: "POST", body: { name: newNodeName.trim() } });
                  setNewNodeCmd(res.command || "");
                  setNewNodeWarning(res.warning || "");
                  setCopiedNodeCmd(false);
                } catch (err) {
                  handleApiError(err, "Failed to generate join token");
                }
              }}
            >
              Generate Token
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Add Trust Rule Modal */}
      <Modal opened={addTrustOpen} onClose={() => setAddTrustOpen(false)} title="Add Trust Rule (30d TTL)">
        <Stack gap="sm">
          <TextInput label="Scope" value={trustScope} onChange={(e) => setTrustScope(e.currentTarget.value)} classNames={{ input: "mono" }} />
          <TextInput label="Match Expression" placeholder="443 or 100.64.0.10" value={trustMatch} onChange={(e) => setTrustMatch(e.currentTarget.value)} classNames={{ input: "mono" }} />
          <TextInput label="Note" placeholder="Why this is expected" value={trustNote} onChange={(e) => setTrustNote(e.currentTarget.value)} />
          <Group justify="flex-end">
            <Button
              variant="filled"
              className="vigil-btn-primary"
              onClick={async () => {
                if (!trustMatch.trim()) return;
                try {
                  await api("/api/trust", {
                    method: "POST",
                    body: { scope: trustScope, match_expr: trustMatch.trim(), note: trustNote.trim(), ttl_days: 30 },
                  });
                  setAddTrustOpen(false);
                  toast("Trust rule saved", "ok");
                  await loadNodesAndTrust();
                } catch (err) {
                  handleApiError(err, "Failed to save trust rule");
                }
              }}
            >
              Save Rule
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Confirm Modal */}
      <Modal opened={!!confirmState} onClose={() => setConfirmState(null)} title={confirmState?.title || "Confirm"}>
        <Stack gap="md">
          <Text size="sm" c="dimmed">{confirmState?.body}</Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" onClick={() => setConfirmState(null)}>Cancel</Button>
            <Button
              variant="filled"
              color={confirmState?.danger === false ? undefined : "red"}
              className={confirmState?.danger === false ? "vigil-btn-primary" : undefined}
              onClick={async () => {
                const fn = confirmState?.onConfirm;
                setConfirmState(null);
                if (fn) {
                  try { await fn(); } catch (err) { handleApiError(err, "Action failed"); }
                }
              }}
            >
              {confirmState?.confirmLabel || "Execute"}
            </Button>
          </Group>
        </Stack>
      </Modal>

      {/* Subtle Toast */}
      {toastMsg && (
        <Paper
          p="xs"
          px="sm"
          style={{
            position: "fixed",
            bottom: 18,
            right: 18,
            zIndex: 9999,
            borderColor: toastMsg.kind === "err" ? "var(--vigil-crit)" : "var(--vigil-ok)",
          }}
        >
          <Text size="xs" fw={500}>{toastMsg.text}</Text>
        </Paper>
      )}
    </div>
  );
}
