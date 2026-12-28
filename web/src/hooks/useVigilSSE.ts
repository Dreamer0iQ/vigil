import { Dispatch, SetStateAction, useEffect, useRef, useState } from "react";
import {
  AIMode,
  extractBooleanSSEField,
  extractStringSSEField,
  normalizeAIMode,
  SSE_EVENTS,
} from "../api";
import { SettingsSubTab } from "../routes";
import { computeSSEBackoffMs, shouldBackoffAfterSSEProbe } from "../utils/v050";

export interface VigilSSELoaders {
  loadAudit: () => Promise<void>;
  loadCron: () => Promise<void>;
  loadGraph: (nodeId?: string | null) => Promise<void>;
  loadIncidents: (f?: string) => Promise<void>;
  loadNodesAndTrust: () => Promise<void>;
  loadOverview: () => Promise<void>;
  loadProviders: () => Promise<void>;
  loadVulns: () => Promise<void>;
}

export interface UseVigilSSEOptions {
  authed: boolean | null;
  tab: string;
  settingsTab: SettingsSubTab;
  drawerOpen: boolean;
  activeIncidentId: string | null;
  openIncident: (id: string, syncHash?: boolean) => Promise<void>;
  toast: (text: string, kind?: "ok" | "err") => void;
  clearSensitiveState: () => void;
  setAuthed: Dispatch<SetStateAction<boolean | null>>;
  setPaused: Dispatch<SetStateAction<boolean>>;
  setAutonomousMode: Dispatch<SetStateAction<boolean>>;
  setAiMode: Dispatch<SetStateAction<AIMode>>;
  setTrace: Dispatch<SetStateAction<any[]>>;
  loaders: VigilSSELoaders;
}

export function useVigilSSE({
  authed,
  tab,
  settingsTab,
  drawerOpen,
  activeIncidentId,
  openIncident,
  toast,
  clearSensitiveState,
  setAuthed,
  setPaused,
  setAutonomousMode,
  setAiMode,
  setTrace,
  loaders,
}: UseVigilSSEOptions) {
  const [tracePaused, setTracePaused] = useState(false);
  const tracePausedRef = useRef(false);
  tracePausedRef.current = tracePaused;
  const [sseState, setSseState] = useState<"connecting" | "live" | "down">("connecting");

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
  const loadersRef = useRef(loaders);
  loadersRef.current = loaders;
  const settersRef = useRef({ setAuthed, setPaused, setAutonomousMode, setAiMode, setTrace });
  settersRef.current = { setAuthed, setPaused, setAutonomousMode, setAiMode, setTrace };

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
      const currentLoaders = loadersRef.current;
      if (targets.has("overview")) void currentLoaders.loadOverview();
      if (targets.has("graph") && curTab === "graph") void currentLoaders.loadGraph();
      if (targets.has("incidents") && curTab === "incidents") void currentLoaders.loadIncidents();
      if (
        (targets.has("incidents") || targets.has("audit")) &&
        drawerOpenRef.current &&
        activeIncidentIdRef.current
      ) {
        void openIncidentRef.current(activeIncidentIdRef.current, false);
      }
      if (targets.has("nodes") && curTab === "nodes") void currentLoaders.loadNodesAndTrust();
      if (targets.has("vulns") && curTab === "vulns") void currentLoaders.loadVulns();
      if (targets.has("cron") && curTab === "cron") void currentLoaders.loadCron();
      if (targets.has("audit") && curTab === "settings" && curSettingsTab === "audit") {
        void currentLoaders.loadAudit();
      }
      if (targets.has("providers") && curTab === "settings" && curSettingsTab === "providers") {
        void currentLoaders.loadProviders();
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
          settersRef.current.setAuthed(false);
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
        settersRef.current.setTrace((prev) => [entry, ...prev].slice(0, 250));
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
          settersRef.current.setPaused(nextPaused);
        }
        scheduleRefresh("overview", "graph");
      } else if (type === "autonomy_updated") {
        const nextAuto = extractBooleanSSEField(parsed, "autonomous_mode");
        if (nextAuto !== null) {
          settersRef.current.setAutonomousMode(nextAuto);
        }
        scheduleRefresh("overview", "audit");
      } else if (type === "ai_mode_updated") {
        const nextMode = extractStringSSEField(parsed, "ai_mode");
        if (nextMode !== null) {
          settersRef.current.setAiMode(normalizeAIMode(nextMode));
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

  return { sseState, tracePaused, setTracePaused };
}
