import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Code,
  Container,
  Group,
  Menu,
  Modal,
  Paper,
  PasswordInput,
  ScrollArea,
  SegmentedControl,
  Select,
  Skeleton,
  Stack,
  Tabs,
  Text,
  TextInput,
  Textarea,
  useMantineColorScheme,
} from "@mantine/core";
import {
  Bug,
  CaretDown,
  ChatCircleText,
  Check,
  Clock,
  Copy,
  GearSix,
  Graph,
  HardDrives,
  Moon,
  PlayCircle,
  Robot,
  ShieldCheck,
  ShieldWarning,
  SignOut,
  SlidersHorizontal,
  SquaresFour,
  StopCircle,
  Sun,
  Trash,
  X,
} from "@phosphor-icons/react";
import {
  AI_MODE_OPTIONS,
  AIMode,
  api,
  ApiError,
  extractBooleanSSEField,
  extractStringSSEField,
  humanizeActionLabel,
  normalizeAIMode,
  SSE_EVENTS,
} from "./api";
import { buildUrlHash, formatTabCount, parseUrlHash, SettingsSubTab, VALID_TABS } from "./routes";
import {
  computeSSEBackoffMs,
  formatBulkVulnToast,
  incidentGroupKey,
  runSequentialBulkAction,
  shouldBackoffAfterSSEProbe,
} from "./utils/v050";
import { SentinelLogo } from "./components/SentinelLogo";
import { MarkdownLite } from "./components/MarkdownLite";
import { OverviewView } from "./views/OverviewView";
import { IncidentsView } from "./views/IncidentsView";
import { TraceView } from "./views/TraceView";
import { isActionableVuln, VulnFinding, VulnsView } from "./views/VulnsView";
import { CronJob, CronView } from "./views/CronView";
import { NodesView } from "./views/NodesView";
import { ProviderDraft, ProvidersView } from "./views/ProvidersView";
import { AuditView } from "./views/AuditView";

const GraphView = lazy(() => import("./views/GraphView"));

export function App() {
  const initialRoute = useMemo(() => parseUrlHash(window.location.hash), []);
  const { colorScheme, toggleColorScheme } = useMantineColorScheme();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [bootRetrying, setBootRetrying] = useState(false);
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
  const [graphOverviewLoading, setGraphOverviewLoading] = useState(false);
  const [graphOverviewError, setGraphOverviewError] = useState<string | null>(null);
  const [selectedGraphNode, setSelectedGraphNode] = useState<string | null>(initialRoute.nodeId);
  const [graphDetail, setGraphDetail] = useState<any>(null);
  const [graphNodeLoading, setGraphNodeLoading] = useState(false);
  const [graphNodeError, setGraphNodeError] = useState<string | null>(null);

  const [incidents, setIncidents] = useState<any[]>([]);
  const [incidentsLoaded, setIncidentsLoaded] = useState(false);
  const [incidentsError, setIncidentsError] = useState<string | null>(null);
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
  const [vulnsError, setVulnsError] = useState<string | null>(null);
  const [vulnScanning, setVulnScanning] = useState(false);

  const [cronJobs, setCronJobs] = useState<CronJob[]>([]);
  const [cronLoaded, setCronLoaded] = useState(false);
  const [cronError, setCronError] = useState<string | null>(null);
  const [cronSuspicious, setCronSuspicious] = useState<number | null>(null);

  const [nodes, setNodes] = useState<any[]>([]);
  const [nodesLoaded, setNodesLoaded] = useState(false);
  const [nodesError, setNodesError] = useState<string | null>(null);
  const [trustRules, setTrustRules] = useState<any[]>([]);
  const [provider, setProvider] = useState<any>(null);
  const [providersLoaded, setProvidersLoaded] = useState(false);
  const [testingLLM, setTestingLLM] = useState(false);
  const [scanningOverview, setScanningOverview] = useState(false);
  const [huntingOverview, setHuntingOverview] = useState(false);
  const [cleaningDisk, setCleaningDisk] = useState(false);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [resolvingIds, setResolvingIds] = useState<Set<string>>(() => new Set());
  const [resolvingActionById, setResolvingActionById] = useState<Record<string, string>>({});
  const [analyzingIds, setAnalyzingIds] = useState<Set<string>>(() => new Set());
  const askEndRef = useRef<HTMLDivElement | null>(null);
  const [audit, setAudit] = useState<any[]>([]);
  const [auditLoaded, setAuditLoaded] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [autonomousMode, setAutonomousMode] = useState(false);
  const [autonomyUpdating, setAutonomyUpdating] = useState(false);
  const [aiMode, setAiMode] = useState<AIMode>("balanced");
  const [aiModeUpdating, setAiModeUpdating] = useState(false);

  const [cloudModalNode, setCloudModalNode] = useState<any | null>(null);
  const [cloudProvider, setCloudProvider] = useState("");
  const [cloudInstanceId, setCloudInstanceId] = useState("");
  const [cloudSaving, setCloudSaving] = useState(false);

  // Modals
  const [askOpen, setAskOpen] = useState(false);
  const [askPrompt, setAskPrompt] = useState("");
  const [askNode, setAskNode] = useState("");
  const [askMessages, setAskMessages] = useState<Array<{ role: "user" | "assistant"; text: string; node?: string }>>([]);
  const [askLoading, setAskLoading] = useState(false);

  useEffect(() => {
    if (askOpen) {
      askEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
    }
  }, [askMessages, askOpen]);

  const [addNodeOpen, setAddNodeOpen] = useState(false);
  const [newNodeName, setNewNodeName] = useState("");
  const [newNodeCmd, setNewNodeCmd] = useState("");
  const [newNodeWarning, setNewNodeWarning] = useState("");
  const [copiedNodeCmd, setCopiedNodeCmd] = useState(false);
  const [addNodeLoading, setAddNodeLoading] = useState(false);

  const [addTrustOpen, setAddTrustOpen] = useState(false);
  const [trustScope, setTrustScope] = useState("port");
  const [trustMatch, setTrustMatch] = useState("");
  const [trustNote, setTrustNote] = useState("");
  const [addTrustLoading, setAddTrustLoading] = useState(false);

  const [confirmState, setConfirmState] = useState<{
    title: string;
    body: string;
    plan?: string;
    confirmLabel?: string;
    danger?: boolean;
    onConfirm: () => Promise<void>;
  } | null>(null);

  const toast = useCallback((text: string, kind: "ok" | "err" = "ok") => {
    setToastMsg({ text, kind });
    setTimeout(
      () => setToastMsg((cur) => (cur?.text === text ? null : cur)),
      kind === "err" ? 6000 : 3200
    );
  }, []);

  const graphNodeAbortRef = useRef<AbortController | null>(null);
  const incidentsAbortRef = useRef<AbortController | null>(null);
  const incidentDetailAbortRef = useRef<AbortController | null>(null);
  const skipNextOverviewEffectRef = useRef(false);

  const clearSensitiveState = useCallback(() => {
    graphNodeAbortRef.current?.abort();
    graphNodeAbortRef.current = null;
    incidentsAbortRef.current?.abort();
    incidentsAbortRef.current = null;
    incidentDetailAbortRef.current?.abort();
    incidentDetailAbortRef.current = null;

    setOverview(null);
    setOverviewLoading(true);
    setHistory([]);
    setPorts([]);
    setServices([]);
    setGraphOverview(null);
    setGraphOverviewLoading(false);
    setGraphOverviewError(null);
    setGraphDetail(null);
    setGraphNodeLoading(false);
    setGraphNodeError(null);
    setIncidents([]);
    setIncidentsLoaded(false);
    setIncidentsError(null);
    setActiveIncidentDetail(null);
    setDrawerOpen(false);
    setAnalyzingIds(new Set());
    setTrace([]);
    setVulns([]);
    setVulnsLoaded(false);
    setVulnsError(null);
    setCronJobs([]);
    setCronLoaded(false);
    setCronError(null);
    setCronSuspicious(null);
    setNodes([]);
    setNodesLoaded(false);
    setNodesError(null);
    setTrustRules([]);
    setProvider(null);
    setProvidersLoaded(false);
    setAudit([]);
    setAuditLoaded(false);
    setAuditError(null);
    setCloudModalNode(null);
    setCloudProvider("");
    setCloudInstanceId("");
    setAskOpen(false);
    setAskPrompt("");
    setAskMessages([]);
    setAddNodeOpen(false);
    setNewNodeName("");
    setNewNodeCmd("");
    setNewNodeWarning("");
    setCopiedNodeCmd(false);
    setAddTrustOpen(false);
    setConfirmState(null);
    skipNextOverviewEffectRef.current = false;
  }, []);

  const handleApiError = useCallback(
    (err: any, fallback = "Request failed") => {
      if (err?.name === "AbortError") {
        return;
      }
      if (err instanceof ApiError && err.status === 401) {
        clearSensitiveState();
        setAuthed(false);
        return;
      }
      if (err?.name === "TimeoutError") {
        toast("Request timed out", "err");
        return;
      }
      toast(err?.message || fallback, "err");
    },
    [toast, clearSensitiveState]
  );

  const authedRef = useRef<boolean | null>(authed);
  authedRef.current = authed;
  const prevAuthedRef = useRef<boolean | null>(null);

  const loadOverview = useCallback(async () => {
    const isAuthed = authedRef.current === true;
    try {
      let ov: any;
      let hist: any;
      let ps: any;
      let sv: any;
      if (isAuthed) {
        [ov, hist, ps, sv] = await Promise.all([
          api("/api/overview"),
          api("/api/metrics/history?limit=48"),
          api("/api/ports"),
          api("/api/services"),
        ]);
      } else {
        // Check cookie session without touching /api/* auth rate-limiter first.
        const sess = await api<{ authenticated?: boolean }>("/api/session");
        if (!sess?.authenticated) {
          setBootError(null);
          clearSensitiveState();
          setAuthed(false);
          return;
        }
        // Probe session with a single request so unauthenticated page loads
        // never fire 4 parallel 401s against the shared login rate limiter.
        ov = await api("/api/overview");
        [hist, ps, sv] = await Promise.all([
          api("/api/metrics/history?limit=48"),
          api("/api/ports"),
          api("/api/services"),
        ]);
      }
      setOverview(ov);
      setPaused(Boolean(ov?.paused));
      setAutonomousMode(Boolean(ov?.autonomous_mode));
      if (ov?.ai_mode) {
        setAiMode(normalizeAIMode(ov.ai_mode));
      }
      setHistory(Array.isArray(hist) ? hist : []);
      setPorts(Array.isArray(ps) ? ps : []);
      setServices(Array.isArray(sv) ? sv : []);
      setOverviewLoading(false);
      setBootError(null);
      if (!isAuthed) {
        skipNextOverviewEffectRef.current = true;
        setAuthed(true);
      }
    } catch (err: any) {
      if (err?.name === "AbortError") {
        return;
      }
      if (err instanceof ApiError && err.status === 401) {
        setBootError(null);
        clearSensitiveState();
        setAuthed(false);
      } else if (isAuthed) {
        setOverviewLoading(false);
        handleApiError(err, "Failed to load overview");
      } else {
        setBootError(err?.message || "Unable to connect to vigil backend");
      }
    }
  }, [handleApiError, clearSensitiveState]);

  const loadGraphOverview = useCallback(async () => {
    setGraphOverviewLoading(true);
    setGraphOverviewError(null);
    try {
      const ov = await api("/api/graph");
      setGraphOverview(ov);
    } catch (err: any) {
      if (err?.name === "AbortError") return;
      setGraphOverviewError(err?.message || "Failed to load graph");
      handleApiError(err, "Failed to load graph");
    } finally {
      setGraphOverviewLoading(false);
    }
  }, [handleApiError]);

  const loadGraphNode = useCallback(
    async (target: string | null) => {
      graphNodeAbortRef.current?.abort();
      if (!target) {
        graphNodeAbortRef.current = null;
        setGraphDetail(null);
        setGraphNodeLoading(false);
        setGraphNodeError(null);
        return;
      }
      const ctrl = new AbortController();
      graphNodeAbortRef.current = ctrl;
      setGraphNodeLoading(true);
      setGraphNodeError(null);
      try {
        const det = await api(`/api/graph/${encodeURIComponent(target)}`, { signal: ctrl.signal });
        if (graphNodeAbortRef.current === ctrl) {
          setGraphDetail(det);
        }
      } catch (err: any) {
        if (ctrl.signal.aborted) return;
        if (graphNodeAbortRef.current === ctrl) {
          setGraphNodeError(err?.message || "Failed to load node graph");
        }
        handleApiError(err, "Failed to load node graph");
      } finally {
        if (graphNodeAbortRef.current === ctrl) {
          setGraphNodeLoading(false);
        }
      }
    },
    [handleApiError]
  );

  const loadGraph = useCallback(
    async (nodeId?: string | null) => {
      const target = nodeId !== undefined ? nodeId : selectedGraphNode;
      await Promise.all([loadGraphOverview(), loadGraphNode(target)]);
    },
    [selectedGraphNode, loadGraphOverview, loadGraphNode]
  );

  const loadIncidents = useCallback(
    async (f?: string) => {
      incidentsAbortRef.current?.abort();
      const ctrl = new AbortController();
      incidentsAbortRef.current = ctrl;
      setIncidentsError(null);
      try {
        const useFilter = f ?? incidentFilter;
        const qs = useFilter && useFilter !== "all" ? `?filter=${encodeURIComponent(useFilter)}` : "";
        const list = await api(`/api/incidents${qs}`, { signal: ctrl.signal });
        if (incidentsAbortRef.current === ctrl) {
          setIncidents(Array.isArray(list) ? list : []);
        }
      } catch (err: any) {
        if (ctrl.signal.aborted) return;
        if (incidentsAbortRef.current === ctrl) {
          setIncidentsError(err?.message || "Failed to load incidents");
        }
        handleApiError(err, "Failed to load incidents");
      } finally {
        if (incidentsAbortRef.current === ctrl) {
          setIncidentsLoaded(true);
        }
      }
    },
    [incidentFilter, handleApiError]
  );

  const loadVulns = useCallback(async () => {
    setVulnsError(null);
    try {
      const list = await api("/api/vulns");
      setVulns(Array.isArray(list) ? list : []);
    } catch (err: any) {
      setVulnsError(err?.message || "Failed to load vulnerabilities");
      handleApiError(err, "Failed to load vulnerabilities");
    } finally {
      setVulnsLoaded(true);
    }
  }, [handleApiError]);

  const loadCron = useCallback(async () => {
    setCronError(null);
    try {
      const res = await api("/api/cron");
      const list: CronJob[] = Array.isArray(res?.cron_jobs)
        ? res.cron_jobs
        : Array.isArray(res)
        ? res
        : [];
      setCronJobs(list);
      setCronSuspicious(
        typeof res?.suspicious === "number"
          ? res.suspicious
          : list.reduce((acc, j) => acc + (j?.suspicious ? 1 : 0), 0)
      );
    } catch (err: any) {
      setCronError(err?.message || "Failed to load scheduled jobs");
      handleApiError(err, "Failed to load scheduled jobs");
    } finally {
      setCronLoaded(true);
    }
  }, [handleApiError]);

  const loadNodesAndTrust = useCallback(async () => {
    setNodesError(null);
    try {
      const [ns, ts] = await Promise.all([api("/api/nodes"), api("/api/trust")]);
      setNodes(Array.isArray(ns) ? ns : []);
      setTrustRules(Array.isArray(ts) ? ts : []);
    } catch (err: any) {
      setNodesError(err?.message || "Failed to load nodes and trust rules");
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
    setAuditError(null);
    try {
      const list = await api("/api/audit?limit=100");
      setAudit(Array.isArray(list) ? list : []);
    } catch (err: any) {
      setAuditError(err?.message || "Failed to load audit log");
      handleApiError(err, "Failed to load audit log");
    } finally {
      setAuditLoaded(true);
    }
  }, [handleApiError]);

  const openIncident = useCallback(
    async (id: string, syncHash = true) => {
      incidentDetailAbortRef.current?.abort();
      const ctrl = new AbortController();
      incidentDetailAbortRef.current = ctrl;
      try {
        const det = await api(`/api/incidents/${encodeURIComponent(id)}`, { signal: ctrl.signal });
        if (incidentDetailAbortRef.current !== ctrl) return;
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
        if (ctrl.signal.aborted) return;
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
  const settingsTabRef = useRef(settingsTab);
  settingsTabRef.current = settingsTab;
  const drawerOpenRef = useRef(drawerOpen);
  drawerOpenRef.current = drawerOpen;
  const activeIncidentIdRef = useRef(activeIncidentId);
  activeIncidentIdRef.current = activeIncidentId;
  const openIncidentRef = useRef(openIncident);
  openIncidentRef.current = openIncident;
  const toastRef = useRef(toast);
  toastRef.current = toast;
  const clearSensitiveStateRef = useRef(clearSensitiveState);
  clearSensitiveStateRef.current = clearSensitiveState;
  const loadersRef = useRef({
    loadAudit,
    loadCron,
    loadGraph,
    loadIncidents,
    loadNodesAndTrust,
    loadOverview,
    loadProviders,
    loadVulns,
  });
  loadersRef.current = {
    loadAudit,
    loadCron,
    loadGraph,
    loadIncidents,
    loadNodesAndTrust,
    loadOverview,
    loadProviders,
    loadVulns,
  };

  // Initial auth check + tab loading
  useEffect(() => {
    loadOverview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const prevAuthed = prevAuthedRef.current;
    prevAuthedRef.current = authed;
    if (!authed) return;
    const skipOverview = skipNextOverviewEffectRef.current;
    skipNextOverviewEffectRef.current = false;
    const justAuthed = prevAuthed !== true;
    if (tab === "overview") {
      if (!skipOverview) loadOverview();
    } else if (justAuthed && !skipOverview) {
      loadOverview();
    }
    if (tab === "graph") loadGraphOverview();
    if (tab === "incidents") loadIncidents();
    if (tab === "vulns") loadVulns();
    if (tab === "cron") loadCron();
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
    loadGraphOverview,
    loadIncidents,
    loadVulns,
    loadCron,
    loadNodesAndTrust,
    loadProviders,
    loadAudit,
  ]);

  useEffect(() => {
    if (!authed || tab !== "graph") return;
    void loadGraphNode(selectedGraphNode);
  }, [authed, tab, selectedGraphNode, loadGraphNode]);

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
    const SSE_REFRESH_DEBOUNCE_MS = 400;
    let disposed = false;
    let es: EventSource | null = null;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let probeInFlight = false;
    let lastProbeAt = 0;
    let consecutiveErrors = 0;
    let openedOnce = false;
    const pendingTargets = new Set<
      "overview" | "graph" | "incidents" | "nodes" | "vulns" | "cron" | "audit" | "providers"
    >();

    const flushRefreshes = () => {
      debounceTimer = null;
      if (disposed || pendingTargets.size === 0) return;
      const targets = new Set(pendingTargets);
      pendingTargets.clear();
      const curTab = tabRef.current;
      const curSettingsTab = settingsTabRef.current;
      const loaders = loadersRef.current;
      if (targets.has("overview")) void loaders.loadOverview();
      if (targets.has("graph") && curTab === "graph") void loaders.loadGraph();
      if (targets.has("incidents") && curTab === "incidents") void loaders.loadIncidents();
      if (
        (targets.has("incidents") || targets.has("audit")) &&
        drawerOpenRef.current &&
        activeIncidentIdRef.current
      ) {
        void openIncidentRef.current(activeIncidentIdRef.current, false);
      }
      if (targets.has("nodes") && curTab === "nodes") void loaders.loadNodesAndTrust();
      if (targets.has("vulns") && curTab === "vulns") void loaders.loadVulns();
      if (targets.has("cron") && curTab === "cron") void loaders.loadCron();
      if (targets.has("audit") && curTab === "settings" && curSettingsTab === "audit") {
        void loaders.loadAudit();
      }
      if (targets.has("providers") && curTab === "settings" && curSettingsTab === "providers") {
        void loaders.loadProviders();
      }
    };

    const scheduleRefresh = (
      ...targets: Array<
        "overview" | "graph" | "incidents" | "nodes" | "vulns" | "cron" | "audit" | "providers"
      >
    ) => {
      targets.forEach((t) => pendingTargets.add(t));
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(flushRefreshes, SSE_REFRESH_DEBOUNCE_MS);
    };

    const scheduleReconnect = (delayMs: number) => {
      if (disposed) return;
      openedOnce = false;
      if (es) {
        es.close();
        es = null;
      }
      if (reconnectTimer) clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (!disposed) connect();
      }, delayMs);
    };

    const probeStreamError = async (streamClosed: boolean) => {
      if (disposed) return;
      if (probeInFlight) {
        if (streamClosed && !openedOnce) {
          scheduleReconnect(computeSSEBackoffMs(consecutiveErrors));
        }
        return;
      }
      const now = Date.now();
      if (now - lastProbeAt < 3000) {
        if (streamClosed && !openedOnce) {
          scheduleReconnect(computeSSEBackoffMs(consecutiveErrors));
        }
        return;
      }
      lastProbeAt = now;
      probeInFlight = true;
      try {
        const resp = await fetch("/api/overview", {
          credentials: "same-origin",
          signal:
            typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
              ? AbortSignal.timeout(10000)
              : undefined,
        });
        if (disposed || openedOnce) return;
        if (resp.status === 401) {
          if (es) {
            es.close();
            es = null;
          }
          clearSensitiveStateRef.current();
          setAuthed(false);
          return;
        }
        if (resp.status === 429) {
          const retryAfterSec = Number(resp.headers.get("Retry-After")) || 15;
          const backoffMs = Math.min(60000, Math.max(5000, retryAfterSec * 1000));
          scheduleReconnect(backoffMs);
          return;
        }
        // If /api/overview succeeded (200) while /api/stream repeatedly failed
        // before opening (e.g. per-IP 429 SSE stream cap), back off cleanly.
        if (shouldBackoffAfterSSEProbe({ openedOnce, consecutiveErrors }, streamClosed)) {
          scheduleReconnect(computeSSEBackoffMs(consecutiveErrors));
        }
      } catch {
        // Network offline — let EventSource retry, or schedule backoff if closed.
        if (!disposed && !openedOnce && streamClosed) {
          scheduleReconnect(computeSSEBackoffMs(consecutiveErrors));
        }
      } finally {
        probeInFlight = false;
      }
    };

    const onEv = (type: string) => (e: MessageEvent) => {
      if (type === "ready") {
        openedOnce = true;
        consecutiveErrors = 0;
        setSseState("live");
        return;
      }
      let parsed: any = e.data;
      try {
        parsed = JSON.parse(e.data);
      } catch {}
      if (!tracePausedRef.current) {
        const entry =
          parsed && typeof parsed === "object"
            ? { ...parsed, type: parsed.type || type, ts: parsed.ts || new Date().toISOString() }
            : { type, payload: parsed, ts: new Date().toISOString() };
        setTrace((prev) => [entry, ...prev].slice(0, 250));
      }
      if (type === "mayday") {
        const title = parsed?.payload?.title || parsed?.title || "CRITICAL MAYDAY event received";
        toastRef.current(String(title), "err");
        scheduleRefresh("overview", "graph", "incidents", "nodes", "cron");
      } else if (
        type === "incident" ||
        type === "incident_created" ||
        type === "incident_updated" ||
        type === "node_online" ||
        type === "node_offline" ||
        type === "node_repinned" ||
        type === "node_updated"
      ) {
        scheduleRefresh("overview", "graph", "incidents", "nodes", "cron");
      } else if (type === "vuln" || type === "vuln_scan") {
        scheduleRefresh("overview", "vulns", "graph");
      } else if (type === "scan" || type === "hunt") {
        scheduleRefresh("overview", "cron");
      } else if (type === "killswitch") {
        const nextPaused = extractBooleanSSEField(parsed, "paused");
        if (nextPaused !== null) {
          setPaused(nextPaused);
        }
        scheduleRefresh("overview", "graph");
      } else if (type === "autonomy_updated") {
        const nextAuto = extractBooleanSSEField(parsed, "autonomous_mode");
        if (nextAuto !== null) {
          setAutonomousMode(nextAuto);
        }
        scheduleRefresh("overview", "audit");
      } else if (type === "ai_mode_updated") {
        const nextMode = extractStringSSEField(parsed, "ai_mode");
        if (nextMode !== null) {
          setAiMode(normalizeAIMode(nextMode));
        }
        scheduleRefresh("overview", "providers", "audit");
      } else if (type === "deploy_phase") {
        scheduleRefresh("overview", "nodes");
      } else if (type === "audit" || type === "cloud_action") {
        scheduleRefresh("overview", "audit", "graph");
      } else if (type === "config_updated") {
        scheduleRefresh("overview", "providers", "graph");
      }
    };

    const connect = () => {
      if (disposed) return;
      openedOnce = false;
      setSseState("connecting");
      const nextEs = new EventSource("/api/stream", { withCredentials: true });
      es = nextEs;
      nextEs.onopen = () => {
        if (disposed || es !== nextEs) return;
        openedOnce = true;
        consecutiveErrors = 0;
        setSseState("live");
      };
      nextEs.onerror = () => {
        if (disposed || es !== nextEs) return;
        // Reset openedOnce whenever an SSE error/drop occurs so subsequent
        // reconnect failures (e.g. per-IP 429 stream cap) engage backoff.
        openedOnce = false;
        consecutiveErrors += 1;
        setSseState("down");
        const streamClosed =
          typeof EventSource !== "undefined" && nextEs.readyState === EventSource.CLOSED;
        void probeStreamError(streamClosed);
      };
      SSE_EVENTS.forEach((ev) => nextEs.addEventListener(ev, onEv(ev)));
    };

    connect();
    return () => {
      disposed = true;
      if (debounceTimer) clearTimeout(debounceTimer);
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (es) es.close();
    };
  }, [authed]);

  // Subtle deduplicated/actionable tab counters (never screaming 1258)
  const incidentTabCount = useMemo(() => {
    if (incidentsLoaded && incidentFilter === "all") {
      const uniqueOpen = new Set<string>();
      for (let idx = 0; idx < incidents.length; idx++) {
        const inc = incidents[idx];
        if (inc.status === "open" || inc.status === "resolving") {
          uniqueOpen.add(incidentGroupKey(inc, idx));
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
      setBootError(null);
      setAuthed(true);
    } catch (err: any) {
      setLoginError(err.message || "Invalid token");
    }
  };

  const handleLogout = async () => {
    try { await api("/api/logout", { method: "POST" }); } catch {}
    clearSensitiveState();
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

  const applyAutonomousMode = async (enabled: boolean) => {
    if (autonomyUpdating) return;
    setAutonomyUpdating(true);
    try {
      const res = await api("/api/autonomy", {
        method: "POST",
        body: { autonomous_mode: enabled },
      });
      const next = Boolean(res?.autonomous_mode);
      setAutonomousMode(next);
      toast(
        next ? "Autonomous Sentinel Mode ENABLED" : "Autonomous Sentinel Mode DISABLED (Supervised)",
        next ? "ok" : "err"
      );
      await loadOverview();
    } catch (err) {
      handleApiError(err, "Failed to update Autonomous Mode");
    } finally {
      setAutonomyUpdating(false);
    }
  };

  const handleToggleAutonomous = () => {
    if (autonomyUpdating) return;
    if (autonomousMode) {
      void applyAutonomousMode(false);
      return;
    }
    setConfirmState({
      title: "Enable Autonomous Sentinel Mode",
      body:
        "Vigil will automatically remediate verified incidents (with PolicyGuard anti-lockout & 24h Undo), " +
        "auto-close non-sensitive benign noise, and auto-contain or apply Cloud Firewall Lock on confirmed MAYDAY compromises. " +
        "Press Pause (kill-switch) at any time to halt autonomous actions immediately.",
      confirmLabel: "Enable Autonomous",
      danger: false,
      onConfirm: async () => {
        await applyAutonomousMode(true);
      },
    });
  };

  const applyAIMode = async (nextMode: AIMode) => {
    if (aiModeUpdating || nextMode === aiMode) return;
    setAiModeUpdating(true);
    try {
      const res = await api("/api/ai-mode", {
        method: "POST",
        body: { ai_mode: nextMode },
      });
      const applied = normalizeAIMode(res?.ai_mode || nextMode);
      setAiMode(applied);
      setProvider((prev: any) => (prev ? { ...prev, ai_mode: applied } : prev));
      const meta = AI_MODE_OPTIONS.find((m) => m.value === applied);
      toast(`AI mode: ${meta?.label || applied} (${meta?.shortDesc || ""})`, "ok");
      await loadOverview();
    } catch (err) {
      handleApiError(err, "Failed to update AI mode");
    } finally {
      setAiModeUpdating(false);
    }
  };

  const openAskModal = useCallback(() => {
    setAskNode((cur) => cur || overview?.node_name || "local");
    setAskOpen(true);
    if (!nodesLoaded) {
      void loadNodesAndTrust();
    }
  }, [overview?.node_name, nodesLoaded, loadNodesAndTrust]);

  const handleAnalyzeIncident = useCallback(
    async (inc: any) => {
      const id = inc?.id ? String(inc.id) : "";
      if (!id || analyzingIds.has(id)) return;
      setAnalyzingIds((prev) => {
        const next = new Set(prev);
        next.add(id);
        return next;
      });
      try {
        await api(`/api/incidents/${encodeURIComponent(id)}/analyze`, {
          method: "POST",
          body: {},
          timeoutMs: 120000,
        });
        toast("Incident analyzed by LLM", "ok");
        await Promise.all([loadIncidents(), loadOverview()]);
        if (drawerOpenRef.current && activeIncidentIdRef.current === id) {
          await openIncident(id, false);
        }
        if (tab === "graph") await loadGraph();
      } catch (err) {
        handleApiError(err, "Incident analysis failed");
      } finally {
        setAnalyzingIds((prev) => {
          if (!prev.has(id)) return prev;
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
      }
    },
    [analyzingIds, toast, loadIncidents, loadOverview, openIncident, tab, loadGraph, handleApiError]
  );

  const notifyResolveOutcome = useCallback(
    (actionLabel: string, res: any) => {
      if (String(res?.status || "").trim().toLowerCase() === "open") {
        const summary = String(res?.summary || "");
        const bracketMatch = summary.match(/\[([^\]]+)\]\s*$/);
        const reason = bracketMatch?.[1]?.trim();
        toast(
          reason
            ? `Still open: ${reason}`
            : "Action completed but incident remained open — inspect details",
          "err"
        );
      } else {
        toast(`Executed ${actionLabel}`, "ok");
      }
    },
    [toast]
  );

  const handleIncidentAction = async (action: string, inc: any) => {
    const actionLabel = humanizeActionLabel(action);
    const nodeId = inc.node_id || overview?.node_name || "local";
    if (action === "firewall_lock" || action === "snap_off") {
      setConfirmState({
        title: action === "snap_off" ? "Snapshot + Power Off" : "Cloud Firewall Lock",
        body: `Execute ${actionLabel} on node ${nodeId} via out-of-band cloud controller?`,
        danger: true,
        onConfirm: async () => {
          await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action }, timeoutMs: 120000 });
          toast(`${actionLabel} sent to ${nodeId}`, "ok");
        },
      });
      return;
    }
    if (
      action === "resolve" ||
      action === "contain" ||
      action === "freeze" ||
      action === "disable_service"
    ) {
      setConfirmState({
        title: `Confirm ${actionLabel}`,
        body: `Execute ${actionLabel} on node ${nodeId} for incident "${inc.title || inc.id}"?`,
        plan: inc.proposed_plan ? String(inc.proposed_plan) : undefined,
        confirmLabel: actionLabel,
        danger: action === "freeze" || action === "disable_service",
        onConfirm: async () => {
          const id = inc?.id ? String(inc.id) : "";
          if (id) {
            setResolvingIds((prev) => {
              const next = new Set(prev);
              next.add(id);
              return next;
            });
            setResolvingActionById((prev) => ({ ...prev, [id]: action }));
          }
          try {
            const res = await api(`/api/incidents/${encodeURIComponent(inc.id)}/resolve`, {
              method: "POST",
              body: { action },
              timeoutMs: 120000,
            });
            notifyResolveOutcome(actionLabel, res);
            await Promise.all([loadIncidents(), loadOverview()]);
            if (drawerOpen) await openIncident(inc.id);
            if (tab === "graph") await loadGraph();
          } finally {
            if (id) {
              setResolvingIds((prev) => {
                if (!prev.has(id)) return prev;
                const next = new Set(prev);
                next.delete(id);
                return next;
              });
              setResolvingActionById((prev) => {
                if (!(id in prev)) return prev;
                const next = { ...prev };
                delete next[id];
                return next;
              });
            }
          }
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
        const res = await api(`/api/incidents/${encodeURIComponent(inc.id)}/resolve`, {
          method: "POST",
          body: { action },
        });
        notifyResolveOutcome(actionLabel, res);
      }
      await Promise.all([loadIncidents(), loadOverview()]);
      if (drawerOpen) await openIncident(inc.id);
      if (tab === "graph") await loadGraph();
    } catch (err) {
      handleApiError(err, `${actionLabel} failed`);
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

  const handleBootRetry = async () => {
    setBootRetrying(true);
    try {
      await loadOverview();
    } finally {
      setBootRetrying(false);
    }
  };

  if (authed === null) {
    if (bootError) {
      return (
        <div className="vigil-login-wrap">
          <Paper p="xl" w={380} style={{ maxWidth: "100%" }} role="alert">
            <Stack gap="md">
              <Group justify="space-between">
                <Group gap="xs">
                  <SentinelLogo size={26} />
                  <Text size="lg" fw={600} style={{ letterSpacing: "-0.02em" }}>vigil</Text>
                </Group>
                <ActionIcon variant="subtle" color="gray" size="md" onClick={toggleColorScheme} title="Toggle theme" aria-label="Toggle theme">
                  {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
                </ActionIcon>
              </Group>
              <Stack gap={4}>
                <Text size="sm" fw={600} style={{ color: "var(--vigil-crit)" }}>
                  Unable to reach vigil server
                </Text>
                <Text size="xs" c="dimmed" className="mono">
                  {bootError}
                </Text>
              </Stack>
              <Group gap="xs">
                <Button
                  fullWidth
                  variant="filled"
                  className="vigil-btn-primary"
                  loading={bootRetrying}
                  onClick={handleBootRetry}
                >
                  Retry
                </Button>
                <Button
                  fullWidth
                  variant="default"
                  disabled={bootRetrying}
                  onClick={() => {
                    setBootError(null);
                    clearSensitiveState();
                    setAuthed(false);
                  }}
                >
                  Sign in
                </Button>
              </Group>
            </Stack>
          </Paper>
        </div>
      );
    }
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
                <ActionIcon variant="subtle" color="gray" size="md" onClick={toggleColorScheme} title="Toggle theme" aria-label="Toggle theme">
                  {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
                </ActionIcon>
              </Group>
              <Text size="xs" c="dimmed">Autonomous server defense &amp; incident telemetry.</Text>
              <PasswordInput
                label="Access Token"
                description="Run sudo vigil token on your server to print the access token."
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
                variant="default"
                size="xs"
                leftSection={<ChatCircleText size={14} />}
                onClick={openAskModal}
              >
                Ask vigil
              </Button>
              <Menu position="bottom-end" width={290} shadow="md">
                <Menu.Target>
                  <Button
                    visibleFrom="md"
                    variant="default"
                    size="xs"
                    loading={aiModeUpdating}
                    leftSection={<SlidersHorizontal size={14} />}
                    rightSection={<CaretDown size={12} />}
                    title="AI Coverage & Depth Mode"
                  >
                    {AI_MODE_OPTIONS.find((m) => m.value === aiMode)?.label || "Balanced"}
                  </Button>
                </Menu.Target>
                <Menu.Dropdown>
                  <Menu.Label>AI Coverage &amp; Depth Mode</Menu.Label>
                  {AI_MODE_OPTIONS.map((opt) => (
                    <Menu.Item
                      key={opt.value}
                      rightSection={aiMode === opt.value ? <Check size={14} /> : null}
                      onClick={() => {
                        void applyAIMode(opt.value);
                      }}
                    >
                      <Text size="xs" fw={600}>{opt.label}</Text>
                      <Text size="xs" c="dimmed">{opt.shortDesc}</Text>
                    </Menu.Item>
                  ))}
                  <Menu.Divider />
                  <Menu.Label>Protected Security Core &amp; Disk Clean always use AI</Menu.Label>
                </Menu.Dropdown>
              </Menu>
              <Button
                variant={autonomousMode ? "light" : "default"}
                color={autonomousMode ? "teal" : undefined}
                size="xs"
                loading={autonomyUpdating}
                leftSection={autonomousMode ? <Robot size={14} /> : <ShieldCheck size={14} />}
                onClick={handleToggleAutonomous}
                title={autonomousMode ? "Autonomous Sentinel Mode is ON (click to switch to Supervised)" : "Supervised Mode (click to enable Autonomous Sentinel Mode)"}
              >
                {autonomousMode ? "Autonomous" : "Supervised"}
              </Button>
              <Button
                variant={paused ? "filled" : "subtle"}
                color={paused ? "red" : "gray"}
                size="xs"
                leftSection={paused ? <PlayCircle size={14} /> : <StopCircle size={14} />}
                onClick={handleKillSwitch}
              >
                {paused ? "Resume" : "Pause"}
              </Button>
              <ActionIcon variant="subtle" color="gray" size="md" onClick={toggleColorScheme} title="Toggle theme" aria-label="Toggle theme">
                {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              </ActionIcon>
              <ActionIcon variant="subtle" color="gray" size="md" onClick={handleLogout} title="Sign out" aria-label="Sign out">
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
              <Tabs.Tab
                value="cron"
                leftSection={<Clock size={14} />}
                rightSection={
                  (cronSuspicious || 0) > 0 ? (
                    <span className="vigil-tab-count" data-tone="warn">
                      {formatTabCount(cronSuspicious || 0)}
                    </span>
                  ) : null
                }
              >
                Cron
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
              scanning={scanningOverview}
              onScan={async () => {
                if (scanningOverview) return;
                setScanningOverview(true);
                try {
                  await api("/api/scan", { method: "POST" });
                  toast("Scan triggered", "ok");
                  await loadOverview();
                } catch (err) {
                  handleApiError(err, "Scan failed");
                } finally {
                  setScanningOverview(false);
                }
              }}
              hunting={huntingOverview}
              onHunt={async () => {
                if (huntingOverview) return;
                setHuntingOverview(true);
                try {
                  await api("/api/hunt", { method: "POST", body: {}, timeoutMs: 120000 });
                  toast("Threat hunt finished", "ok");
                  await Promise.all([loadOverview(), loadIncidents()]);
                } catch (err) {
                  handleApiError(err, "Threat hunt failed");
                } finally {
                  setHuntingOverview(false);
                }
              }}
              cleaning={cleaningDisk}
              onClean={async () => {
                if (cleaningDisk) return;
                setCleaningDisk(true);
                try {
                  const res = await api("/api/clean", { method: "POST", body: {}, timeoutMs: 120000 });
                  toast("Smart cleanup report ready", "ok");
                  await Promise.all([loadOverview(), loadIncidents()]);
                  const incId = res?.id || res?.incident?.id;
                  if (incId) {
                    navigateRoute("incidents", { incidentId: incId });
                    void openIncident(incId, true);
                  }
                } catch (err) {
                  handleApiError(err, "Smart cleanup failed");
                } finally {
                  setCleaningDisk(false);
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
              onOpenGraph={() => navigateRoute("graph")}
              onOpenIncidents={() => navigateRoute("incidents")}
              onOpenVulns={() => navigateRoute("vulns")}
            />
          </Tabs.Panel>

          <Tabs.Panel value="graph" keepMounted={false}>
            {tab === "graph" && (
              <Suspense
                fallback={
                  <Paper p="md">
                    <Stack gap="sm">
                      <Skeleton height={22} width="32%" radius="sm" />
                      <Skeleton height={440} radius="md" />
                    </Stack>
                  </Paper>
                }
              >
                <GraphView
                  overview={graphOverview}
                  nodeDetail={graphDetail}
                  overviewLoading={graphOverviewLoading}
                  overviewError={graphOverviewError}
                  nodeLoading={graphNodeLoading}
                  nodeError={graphNodeError}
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
              </Suspense>
            )}
          </Tabs.Panel>

          <Tabs.Panel value="incidents">
            <IncidentsView
              incidents={incidents}
              loading={!incidentsLoaded}
              error={incidentsError}
              onRetry={() => loadIncidents()}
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
              onAnalyze={handleAnalyzeIncident}
              resolvingIds={resolvingIds}
              resolvingActionById={resolvingActionById}
              analyzingIds={analyzingIds}
            />
          </Tabs.Panel>

          <Tabs.Panel value="vulns">
            <VulnsView
              vulns={vulns}
              loading={!vulnsLoaded}
              error={vulnsError}
              onRetry={() => loadVulns()}
              scanning={vulnScanning}
              onScan={async () => {
                setVulnScanning(true);
                try {
                  const res = await api("/api/vulns/scan", { method: "POST", timeoutMs: 120000 });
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
                  const res = await api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" });
                  const past =
                    act === "accept"
                      ? "Vulnerability accepted"
                      : act === "quarantine"
                      ? "Vulnerability quarantined"
                      : "Vulnerability restored";
                  const auditWarn =
                    typeof res?.audit_warning === "string" ? res.audit_warning.trim() : "";
                  if (auditWarn) {
                    toast(`${past} (audit warning: ${auditWarn})`, "err");
                  } else {
                    toast(past, "ok");
                  }
                  await Promise.all([loadVulns(), loadOverview()]);
                } catch (err) {
                  handleApiError(err, "Vulnerability update failed");
                }
              }}
              onBulkAction={async (ids, act) => {
                let authAborted = false;
                try {
                  const res = await runSequentialBulkAction(ids, (id) =>
                    api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" })
                  );
                  if (res.authError) {
                    authAborted = true;
                    handleApiError(res.authError, "Session expired");
                    return;
                  }
                  const msg = formatBulkVulnToast(act, res);
                  toast(msg.text, msg.kind);
                } catch (err) {
                  handleApiError(err, "Bulk vulnerability update failed");
                } finally {
                  if (!authAborted) {
                    await Promise.all([loadVulns(), loadOverview()]);
                  }
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="cron">
            <CronView
              jobs={cronJobs}
              loading={!cronLoaded}
              error={cronError}
              nodes={nodes}
              onRefresh={() => loadCron()}
            />
          </Tabs.Panel>

          <Tabs.Panel value="nodes">
            <NodesView
              nodes={nodes}
              trustRules={trustRules}
              role={overview?.role || "solo"}
              loading={!nodesLoaded}
              error={nodesError}
              onRetry={() => loadNodesAndTrust()}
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
              onUnquarantineNode={(nodeId) => {
                setConfirmState({
                  title: "Unquarantine Node",
                  body: `Clear tamper alerts and remove quarantine state for node ${nodeId}? Only proceed after verifying node binary integrity.`,
                  confirmLabel: "Unquarantine",
                  danger: false,
                  onConfirm: async () => {
                    const res = await api(`/api/nodes/${encodeURIComponent(nodeId)}/unquarantine`, {
                      method: "POST",
                      body: {},
                    });
                    if (typeof res?.audit_warning === "string" && res.audit_warning.trim()) {
                      toast(`Unquarantined ${nodeId} (audit warning: ${res.audit_warning.trim()})`, "err");
                    } else {
                      toast(`Unquarantined ${nodeId}`, "ok");
                    }
                    await Promise.all([loadNodesAndTrust(), loadOverview(), loadIncidents()]);
                  },
                });
              }}
              onEditCloudBinding={(node) => {
                setCloudModalNode(node);
                setCloudProvider(String(node?.cloud_provider || "").toLowerCase());
                setCloudInstanceId(String(node?.cloud_instance_id || ""));
              }}
              onCloudAction={(nodeId, action) => {
                const actionLabel = humanizeActionLabel(action);
                setConfirmState({
                  title: action === "snap_off" ? "Snapshot + Power Off" : "Cloud Firewall Lock",
                  body: `Execute ${actionLabel} on node ${nodeId} via out-of-band cloud API?`,
                  danger: true,
                  onConfirm: async () => {
                    await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action } });
                    toast(`${actionLabel} dispatched to ${nodeId}`, "ok");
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
                  aiMode={aiMode}
                  aiModeUpdating={aiModeUpdating}
                  onChangeAIMode={applyAIMode}
                  testing={testingLLM}
                  onSave={async (payload) => {
                    try {
                      const res = await api("/api/providers", { method: "PUT", body: payload });
                      setProvider(res);
                      if (res?.ai_mode) {
                        setAiMode(normalizeAIMode(res.ai_mode));
                      }
                      toast("Provider settings saved", "ok");
                      return true;
                    } catch (err) {
                      handleApiError(err, "Failed to save provider settings");
                      return false;
                    }
                  }}
                  onTest={async (draft: ProviderDraft) => {
                    setTestingLLM(true);
                    try {
                      const res = await api("/api/providers/test", { method: "POST", body: draft });
                      const lat = typeof res.latency_ms === "number" ? ` (${res.latency_ms}ms)` : "";
                      toast(
                        (res.message || res.error || (res.ok ? "Connection OK" : "Test failed")) +
                          (res.ok ? lat : ""),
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
                  error={auditError}
                  onRetry={() => loadAudit()}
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
      <Modal
        opened={askOpen}
        onClose={() => setAskOpen(false)}
        title="Ask vigil (read-only)"
        size="lg"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const q = askPrompt.trim();
            if (!q || askLoading) return;
            const targetNode = askNode || overview?.node_name || "local";
            setAskMessages((prev) => [...prev, { role: "user", text: q, node: targetNode }]);
            setAskPrompt("");
            setAskLoading(true);
            try {
              const res = await api("/api/ask", {
                method: "POST",
                body: { node_id: targetNode, prompt: q },
                timeoutMs: 120000,
              });
              setAskMessages((prev) => [
                ...prev,
                { role: "assistant", text: res.answer || "(empty response)", node: targetNode },
              ]);
            } catch (err) {
              handleApiError(err, "Ask failed");
              setAskMessages((prev) => [
                ...prev,
                { role: "assistant", text: "Request failed. Check provider settings and try again.", node: targetNode },
              ]);
            } finally {
              setAskLoading(false);
            }
          }}
        >
          <Stack gap="sm">
            <Group justify="space-between" align="flex-end" wrap="wrap" gap="xs">
              <Select
                label="Target Node"
                aria-label="Target node for Ask vigil"
                data={Array.from(
                  new Set(
                    [overview?.node_name || "local", ...nodes.map((n) => String(n.id || n.name || "").trim())].filter(
                      Boolean
                    )
                  )
                ).map((id) => ({ value: id, label: id }))}
                value={askNode || overview?.node_name || "local"}
                onChange={(val) => setAskNode(val || overview?.node_name || "local")}
                allowDeselect={false}
                w={220}
              />
              {askMessages.length > 0 && (
                <Button
                  type="button"
                  variant="subtle"
                  color="gray"
                  size="xs"
                  leftSection={<Trash size={13} />}
                  onClick={() => setAskMessages([])}
                >
                  Clear history
                </Button>
              )}
            </Group>

            <Group gap={6} wrap="wrap">
              {[
                "Check disk & safe caches",
                "Any suspicious processes?",
                "Top urgent CVEs",
              ].map((chip) => (
                <Button
                  key={chip}
                  type="button"
                  variant="default"
                  size="xs"
                  onClick={() => setAskPrompt(chip)}
                >
                  {chip}
                </Button>
              ))}
            </Group>

            {askMessages.length > 0 && (
              <ScrollArea.Autosize mah={340} type="auto" offsetScrollbars>
                <Stack gap="xs">
                  {askMessages.map((msg, idx) => (
                    <Paper
                      key={`ask-msg-${idx}`}
                      p="sm"
                      style={{
                        background:
                          msg.role === "user" ? "var(--vigil-surface-2)" : "var(--vigil-surface)",
                      }}
                    >
                      <Group justify="space-between" mb={4}>
                        <Text size="xs" fw={600} c="dimmed">
                          {msg.role === "user" ? "You" : "vigil"}
                        </Text>
                        {msg.node && (
                          <Text size="xs" c="dimmed" className="mono">
                            {msg.node}
                          </Text>
                        )}
                      </Group>
                      {msg.role === "assistant" ? (
                        <MarkdownLite text={msg.text} />
                      ) : (
                        <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
                          {msg.text}
                        </Text>
                      )}
                    </Paper>
                  ))}
                  <div ref={askEndRef} />
                </Stack>
              </ScrollArea.Autosize>
            )}

            <Textarea
              aria-label="Ask vigil a question"
              placeholder="Why did RAM spike? What owns port 1080? (Enter to send, Shift+Enter for newline)"
              minRows={2}
              value={askPrompt}
              onChange={(e) => setAskPrompt(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  e.currentTarget.form?.requestSubmit();
                }
              }}
            />
            <Group justify="flex-end">
              <Button
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                loading={askLoading}
              >
                Ask
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Add Node Modal */}
      <Modal
        opened={addNodeOpen}
        onClose={() => {
          setAddNodeOpen(false);
          setNewNodeName("");
          setNewNodeCmd("");
          setNewNodeWarning("");
          setCopiedNodeCmd(false);
        }}
        title="Enroll Remote Node"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!newNodeName.trim() || addNodeLoading) return;
            setNewNodeCmd("");
            setNewNodeWarning("");
            setCopiedNodeCmd(false);
            setAddNodeLoading(true);
            try {
              const res = await api("/api/nodes/token", { method: "POST", body: { name: newNodeName.trim() } });
              setNewNodeCmd(res.command || "");
              setNewNodeWarning(res.warning || "");
              setCopiedNodeCmd(false);
            } catch (err) {
              handleApiError(err, "Failed to generate join token");
            } finally {
              setAddNodeLoading(false);
            }
          }}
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
                    type="button"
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
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                loading={addNodeLoading}
              >
                Generate Token
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Add Trust Rule Modal */}
      <Modal opened={addTrustOpen} onClose={() => setAddTrustOpen(false)} title="Add Trust Rule (30d TTL)">
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!trustMatch.trim() || addTrustLoading) return;
            setAddTrustLoading(true);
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
            } finally {
              setAddTrustLoading(false);
            }
          }}
        >
          <Stack gap="sm">
            <TextInput label="Scope" value={trustScope} onChange={(e) => setTrustScope(e.currentTarget.value)} classNames={{ input: "mono" }} />
            <TextInput label="Match Expression" placeholder="443 or 100.64.0.10" value={trustMatch} onChange={(e) => setTrustMatch(e.currentTarget.value)} classNames={{ input: "mono" }} />
            <TextInput label="Note" placeholder="Why this is expected" value={trustNote} onChange={(e) => setTrustNote(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                loading={addTrustLoading}
              >
                Save Rule
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Cloud Binding Modal */}
      <Modal
        opened={!!cloudModalNode}
        onClose={() => {
          if (!cloudSaving) setCloudModalNode(null);
        }}
        title={`Cloud Binding · ${cloudModalNode?.name || cloudModalNode?.id || ""}`}
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!cloudModalNode || cloudSaving) return;
            setCloudSaving(true);
            try {
              const prov = cloudProvider.trim().toLowerCase();
              const res = await api(
                `/api/nodes/${encodeURIComponent(cloudModalNode.id)}/cloud`,
                {
                  method: "PUT",
                  body: {
                    provider: prov,
                    instance_id: prov ? cloudInstanceId.trim() : "",
                  },
                }
              );
              if (typeof res?.audit_warning === "string" && res.audit_warning.trim()) {
                toast(`Cloud binding saved (audit warning: ${res.audit_warning.trim()})`, "err");
              } else {
                toast(prov ? `Cloud binding updated (${prov})` : "Cloud binding cleared", "ok");
              }
              setCloudModalNode(null);
              await Promise.all([loadNodesAndTrust(), loadOverview()]);
            } catch (err) {
              handleApiError(err, "Failed to update cloud binding");
            } finally {
              setCloudSaving(false);
            }
          }}
        >
          <Stack gap="sm">
            <Select
              label="Cloud Provider"
              aria-label="Cloud provider"
              data={[
                { label: "None (clear binding)", value: "" },
                { label: "Hetzner Cloud", value: "hetzner" },
                { label: "Proxmox VE", value: "proxmox" },
                { label: "Webhook", value: "webhook" },
              ]}
              value={cloudProvider}
              onChange={(v) => {
                const next = v || "";
                setCloudProvider(next);
                if (!next) setCloudInstanceId("");
              }}
              allowDeselect={false}
            />
            <TextInput
              label="Instance ID"
              placeholder={
                cloudProvider === "hetzner"
                  ? "12345678"
                  : cloudProvider === "proxmox"
                  ? "node-1/qemu/101"
                  : cloudProvider === "webhook"
                  ? "srv-01"
                  : "Select a provider first"
              }
              value={cloudInstanceId}
              disabled={!cloudProvider}
              required={Boolean(cloudProvider)}
              onChange={(e) => setCloudInstanceId(e.currentTarget.value)}
              classNames={{ input: "mono" }}
            />
            <Group justify="flex-end" gap="xs">
              <Button variant="default" disabled={cloudSaving} onClick={() => setCloudModalNode(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="filled" className="vigil-btn-primary" loading={cloudSaving}>
                {cloudProvider ? "Save Binding" : "Clear Binding"}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Confirm Modal */}
      <Modal
        opened={!!confirmState}
        onClose={() => {
          if (!confirmBusy) setConfirmState(null);
        }}
        closeOnClickOutside={!confirmBusy}
        closeOnEscape={!confirmBusy}
        withCloseButton={!confirmBusy}
        title={confirmState?.title || "Confirm"}
      >
        <Stack gap="md">
          <Text size="sm" c="dimmed">{confirmState?.body}</Text>
          {confirmState?.plan && (
            <div>
              <Text size="xs" fw={600} c="dimmed" mb={6}>Proposed Plan</Text>
              <Code block className="mono">{confirmState.plan}</Code>
            </div>
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={confirmBusy} onClick={() => setConfirmState(null)}>
              Cancel
            </Button>
            <Button
              variant="filled"
              color={confirmState?.danger === false ? undefined : "red"}
              className={confirmState?.danger === false ? "vigil-btn-primary" : undefined}
              loading={confirmBusy}
              onClick={async () => {
                if (confirmBusy) return;
                const fn = confirmState?.onConfirm;
                if (!fn) {
                  setConfirmState(null);
                  return;
                }
                setConfirmBusy(true);
                try {
                  await fn();
                  setConfirmState(null);
                } catch (err) {
                  handleApiError(err, "Action failed");
                } finally {
                  setConfirmBusy(false);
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
          role={toastMsg.kind === "err" ? "alert" : "status"}
          aria-live={toastMsg.kind === "err" ? "assertive" : "polite"}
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
          <Group gap="xs" wrap="nowrap" align="center">
            <Text size="xs" fw={500}>{toastMsg.text}</Text>
            <ActionIcon
              size="xs"
              variant="subtle"
              color="gray"
              aria-label="Dismiss notification"
              onClick={() => setToastMsg(null)}
            >
              <X size={12} />
            </ActionIcon>
          </Group>
        </Paper>
      )}
    </div>
  );
}
