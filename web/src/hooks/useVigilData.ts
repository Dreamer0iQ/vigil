import { Dispatch, SetStateAction, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AI_MODE_OPTIONS,
  AIMode,
  api,
  ApiError,
  humanizeActionLabel,
  normalizeAIMode,
  type VulnPatchPlan,
  type VulnPatchResult,
} from "../api";
import { buildUrlHash, SettingsSubTab } from "../routes";
import { incidentGroupKey } from "../utils/v050";
import { CronJob } from "../views/CronView";
import { ProviderDraft } from "../views/ProvidersView";
import { isActionableVuln, VulnFinding } from "../views/VulnsView";

export interface ConfirmState {
  title: string;
  body: string;
  plan?: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => Promise<void>;
}

export interface AskMessage {
  role: "user" | "assistant";
  text: string;
  node?: string;
}

export interface UseVigilDataOptions {
  authed: boolean | null;
  setAuthed: Dispatch<SetStateAction<boolean | null>>;
  setBootError: Dispatch<SetStateAction<string | null>>;
  tab: string;
  settingsTab: SettingsSubTab;
  selectedGraphNode: string | null;
  activeIncidentId: string | null;
  setActiveIncidentId: Dispatch<SetStateAction<string | null>>;
  toast: (text: string, kind?: "ok" | "err") => void;
}

export function useVigilData({
  authed,
  setAuthed,
  setBootError,
  tab,
  settingsTab,
  selectedGraphNode,
  activeIncidentId,
  setActiveIncidentId,
  toast,
}: UseVigilDataOptions) {
  const [overview, setOverview] = useState<any>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [history, setHistory] = useState<any[]>([]);
  const [ports, setPorts] = useState<any[]>([]);
  const [services, setServices] = useState<any[]>([]);

  const [graphOverview, setGraphOverview] = useState<any>(null);
  const [graphOverviewLoading, setGraphOverviewLoading] = useState(false);
  const [graphOverviewError, setGraphOverviewError] = useState<string | null>(null);
  const [graphDetail, setGraphDetail] = useState<any>(null);
  const [graphNodeLoading, setGraphNodeLoading] = useState(false);
  const [graphNodeError, setGraphNodeError] = useState<string | null>(null);

  const [incidents, setIncidents] = useState<any[]>([]);
  const [incidentsLoaded, setIncidentsLoaded] = useState(false);
  const [incidentsError, setIncidentsError] = useState<string | null>(null);
  const [incidentFilter, setIncidentFilter] = useState("all");
  const [activeIncidentDetail, setActiveIncidentDetail] = useState<any>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [trace, setTrace] = useState<any[]>([]);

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
  const [askMessages, setAskMessages] = useState<AskMessage[]>([]);
  const [askLoading, setAskLoading] = useState(false);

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

  const [confirmState, setConfirmState] = useState<ConfirmState | null>(null);

  const graphNodeAbortRef = useRef<AbortController | null>(null);
  const incidentsAbortRef = useRef<AbortController | null>(null);
  const incidentDetailAbortRef = useRef<AbortController | null>(null);
  const skipNextOverviewEffectRef = useRef(false);

  const drawerOpenRef = useRef(drawerOpen);
  drawerOpenRef.current = drawerOpen;
  const activeIncidentIdRef = useRef(activeIncidentId);
  activeIncidentIdRef.current = activeIncidentId;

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
    setPaused(false);
    setAutonomousMode(false);
    setAutonomyUpdating(false);
    setAiMode("balanced");
    setAiModeUpdating(false);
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
    [toast, clearSensitiveState, setAuthed]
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
      if (typeof ov?.cron_suspicious === "number") {
        setCronSuspicious(ov.cron_suspicious);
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
  }, [handleApiError, clearSensitiveState, setAuthed, setBootError]);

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
    [handleApiError, setActiveIncidentId]
  );

  const closeIncidentDrawer = useCallback(() => {
    setDrawerOpen(false);
    setActiveIncidentId(null);
    if (window.location.hash.startsWith("#incidents/")) {
      window.location.hash = "#incidents";
    }
  }, [setActiveIncidentId]);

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
    if (tab === "cron") {
      loadCron();
      if (!nodesLoaded) loadNodesAndTrust();
    }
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

  const applyAIMode = async (nextMode: AIMode): Promise<boolean> => {
    if (aiModeUpdating || nextMode === aiMode) return true;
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
      return true;
    } catch (err) {
      handleApiError(err, "Failed to update AI mode");
      return false;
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
            if (drawerOpenRef.current) await openIncident(inc.id);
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
      if (drawerOpenRef.current) await openIncident(inc.id);
      if (tab === "graph") await loadGraph();
    } catch (err) {
      handleApiError(err, `${actionLabel} failed`);
    }
  };

  const handleOverviewScan = async () => {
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
  };

  const handleOverviewHunt = async () => {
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
  };

  const handleOverviewWork = async () => {
    try {
      await api("/api/work", { method: "POST", body: { minutes: 30 } });
      toast("Quiet window enabled (30m)", "ok");
      await loadOverview();
    } catch (err) {
      handleApiError(err, "Failed to enable quiet window");
    }
  };

  const handleUndoGraphAction = async (id: string): Promise<boolean> => {
    try {
      await api(`/api/audit/${encodeURIComponent(id)}/undo`, { method: "POST" });
      toast("Action reverted", "ok");
      await loadGraph();
      return true;
    } catch (err) {
      handleApiError(err, "Failed to revert action");
      return false;
    }
  };

  const handleVulnScan = async () => {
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
  };

  const handleVulnAction = async (id: string, act: "quarantine" | "restore" | "accept") => {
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
  };

  const handlePlanVulnPatch = async (id: string): Promise<VulnPatchPlan> => {
    return (await api(`/api/vulns/${encodeURIComponent(id)}/patch-plan`, {
      method: "POST",
      timeoutMs: 120000,
    })) as VulnPatchPlan;
  };

  const handleApplyVulnPatch = async (id: string): Promise<VulnPatchResult> => {
    try {
      const res = (await api(`/api/vulns/${encodeURIComponent(id)}/patch`, {
        method: "POST",
        timeoutMs: 300000,
      })) as VulnPatchResult;
      const summary = res.post_check_summary ? ` — ${res.post_check_summary}` : "";
      const prefix =
        res.fixed_count > 0
          ? `Patched ${res.package} (${res.fixed_count} CVE fixed)`
          : `Patched ${res.package}`;
      toast(`${prefix}${summary}`, res.post_check_ok ? "ok" : "err");
      await Promise.all([loadVulns(), loadOverview(), loadAudit()]);
      return res;
    } catch (err) {
      handleApiError(err, "Package patch failed");
      throw err;
    }
  };

  const handleRepinNode = (nodeId: string) => {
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
  };

  const handleUnquarantineNode = (nodeId: string) => {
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
  };

  const handleEditCloudBinding = (node: any) => {
    setCloudModalNode(node);
    setCloudProvider(String(node?.cloud_provider || "").toLowerCase());
    setCloudInstanceId(String(node?.cloud_instance_id || ""));
  };

  const handleCloudAction = (nodeId: string, action: string) => {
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
  };

  const handleDeleteTrust = async (id: string) => {
    try {
      await api(`/api/trust/${encodeURIComponent(id)}`, { method: "DELETE" });
      toast("Trust rule removed", "ok");
      await loadNodesAndTrust();
    } catch (err) {
      handleApiError(err, "Failed to delete trust rule");
    }
  };

  const handleSaveProviders = async (payload: Record<string, any>) => {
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
  };

  const handleTestProviders = async (draft: ProviderDraft) => {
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
  };

  const handleConfirmAudit = async (id: string) => {
    try {
      await api(`/api/audit/${encodeURIComponent(id)}/confirm`, { method: "POST" });
      toast("Change confirmed", "ok");
      await loadAudit();
    } catch (err) {
      handleApiError(err, "Failed to confirm change");
    }
  };

  const handleUndoAudit = async (id: string) => {
    try {
      await api(`/api/audit/${encodeURIComponent(id)}/undo`, { method: "POST" });
      toast("Action reverted", "ok");
      await loadAudit();
    } catch (err) {
      handleApiError(err, "Failed to revert action");
    }
  };

  return {
    overview,
    overviewLoading,
    setOverviewLoading,
    history,
    ports,
    services,
    graphOverview,
    graphOverviewLoading,
    graphOverviewError,
    graphDetail,
    setGraphDetail,
    graphNodeLoading,
    graphNodeError,
    incidents,
    incidentsLoaded,
    incidentsError,
    incidentFilter,
    setIncidentFilter,
    activeIncidentDetail,
    drawerOpen,
    setDrawerOpen,
    trace,
    setTrace,
    vulns,
    vulnsLoaded,
    vulnsError,
    vulnScanning,
    cronJobs,
    cronLoaded,
    cronError,
    cronSuspicious,
    nodes,
    nodesLoaded,
    nodesError,
    trustRules,
    provider,
    providersLoaded,
    testingLLM,
    scanningOverview,
    huntingOverview,
    cleaningDisk,
    setCleaningDisk,
    confirmBusy,
    setConfirmBusy,
    resolvingIds,
    resolvingActionById,
    analyzingIds,
    audit,
    auditLoaded,
    auditError,
    paused,
    setPaused,
    autonomousMode,
    setAutonomousMode,
    autonomyUpdating,
    aiMode,
    setAiMode,
    aiModeUpdating,
    cloudModalNode,
    setCloudModalNode,
    cloudProvider,
    setCloudProvider,
    cloudInstanceId,
    setCloudInstanceId,
    cloudSaving,
    setCloudSaving,
    askOpen,
    setAskOpen,
    askPrompt,
    setAskPrompt,
    askNode,
    setAskNode,
    askMessages,
    setAskMessages,
    askLoading,
    setAskLoading,
    addNodeOpen,
    setAddNodeOpen,
    newNodeName,
    setNewNodeName,
    newNodeCmd,
    setNewNodeCmd,
    newNodeWarning,
    setNewNodeWarning,
    copiedNodeCmd,
    setCopiedNodeCmd,
    addNodeLoading,
    setAddNodeLoading,
    addTrustOpen,
    setAddTrustOpen,
    trustScope,
    setTrustScope,
    trustMatch,
    setTrustMatch,
    trustNote,
    setTrustNote,
    addTrustLoading,
    setAddTrustLoading,
    confirmState,
    setConfirmState,
    clearSensitiveState,
    handleApiError,
    loadOverview,
    loadGraphOverview,
    loadGraphNode,
    loadGraph,
    loadIncidents,
    loadVulns,
    loadCron,
    loadNodesAndTrust,
    loadProviders,
    loadAudit,
    openIncident,
    closeIncidentDrawer,
    incidentTabCount,
    actionableVulnCount,
    handleKillSwitch,
    applyAIMode,
    handleToggleAutonomous,
    openAskModal,
    handleAnalyzeIncident,
    handleIncidentAction,
    handleOverviewScan,
    handleOverviewHunt,
    handleOverviewWork,
    handleUndoGraphAction,
    handleVulnScan,
    handleVulnAction,
    handlePlanVulnPatch,
    handleApplyVulnPatch,
    handleRepinNode,
    handleUnquarantineNode,
    handleEditCloudBinding,
    handleCloudAction,
    handleDeleteTrust,
    handleSaveProviders,
    handleTestProviders,
    handleConfirmAudit,
    handleUndoAudit,
  };
}
