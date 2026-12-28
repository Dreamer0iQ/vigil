import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import {
  ActionIcon,
  Container,
  Group,
  Paper,
  SegmentedControl,
  Skeleton,
  Stack,
  Tabs,
  Text,
  useMantineColorScheme,
} from "@mantine/core";
import {
  Bug,
  Clock,
  GearSix,
  Graph,
  HardDrives,
  ShieldWarning,
  SquaresFour,
  X,
} from "@phosphor-icons/react";
import { api } from "./api";
import { buildUrlHash, formatTabCount, parseUrlHash, SettingsSubTab, VALID_TABS } from "./routes";
import { formatBulkVulnToast, runSequentialBulkAction } from "./utils/v050";
import { AppModals } from "./components/AppModals";
import { AppTopbar } from "./components/AppTopbar";
import { LoginScreen } from "./components/LoginScreen";
import { useVigilData } from "./hooks/useVigilData";
import { useVigilSSE } from "./hooks/useVigilSSE";
import { OverviewView } from "./views/OverviewView";
import { IncidentsView } from "./views/IncidentsView";
import { TraceView } from "./views/TraceView";
import { VulnsView } from "./views/VulnsView";
import { CronView } from "./views/CronView";
import { NodesView } from "./views/NodesView";
import { ProvidersView } from "./views/ProvidersView";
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
  const [selectedGraphNode, setSelectedGraphNode] = useState<string | null>(initialRoute.nodeId);
  const [activeIncidentId, setActiveIncidentId] = useState<string | null>(initialRoute.incidentId);
  const [toastMsg, setToastMsg] = useState<{ text: string; kind: "ok" | "err" } | null>(null);

  const toast = useCallback((text: string, kind: "ok" | "err" = "ok") => {
    setToastMsg({ text, kind });
    setTimeout(
      () => setToastMsg((cur) => (cur?.text === text ? null : cur)),
      kind === "err" ? 6000 : 3200
    );
  }, []);

  const data = useVigilData({
    authed,
    setAuthed,
    setBootError,
    tab,
    settingsTab,
    selectedGraphNode,
    activeIncidentId,
    setActiveIncidentId,
    toast,
  });

  const { sseState, tracePaused, setTracePaused } = useVigilSSE({
    authed,
    tab,
    settingsTab,
    drawerOpen: data.drawerOpen,
    activeIncidentId,
    openIncident: data.openIncident,
    toast,
    clearSensitiveState: data.clearSensitiveState,
    setAuthed,
    setPaused: data.setPaused,
    setAutonomousMode: data.setAutonomousMode,
    setAiMode: data.setAiMode,
    setTrace: data.setTrace,
    loaders: {
      loadAudit: data.loadAudit,
      loadCron: data.loadCron,
      loadGraph: data.loadGraph,
      loadIncidents: data.loadIncidents,
      loadNodesAndTrust: data.loadNodesAndTrust,
      loadOverview: data.loadOverview,
      loadProviders: data.loadProviders,
      loadVulns: data.loadVulns,
    },
  });

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError("");
    try {
      await api("/api/login", { method: "POST", body: { token: loginToken.trim() } });
      setLoginToken("");
      data.setOverviewLoading(true);
      setBootError(null);
      setAuthed(true);
    } catch (err: any) {
      setLoginError(err.message || "Invalid token");
    }
  };

  const handleLogout = async () => {
    try { await api("/api/logout", { method: "POST" }); } catch {}
    data.clearSensitiveState();
    setAuthed(false);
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
        data.setGraphDetail(null);
      }
      if (safeTab === "settings" && opts?.settingsTab) {
        setSettingsTab(opts.settingsTab);
      }
      if (safeTab === "incidents") {
        if (opts?.incidentId !== undefined) {
          setActiveIncidentId(opts.incidentId);
          if (!opts.incidentId) data.setDrawerOpen(false);
        }
      } else {
        data.setDrawerOpen(false);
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
    [selectedGraphNode, settingsTab, activeIncidentId, data.setGraphDetail, data.setDrawerOpen]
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
          data.setGraphDetail(null);
        }
        return parsed.nodeId;
      });
      if (parsed.tab === "settings") {
        setSettingsTab(parsed.settingsTab);
      }
      if (parsed.tab === "incidents") {
        setActiveIncidentId(parsed.incidentId);
        if (!parsed.incidentId) {
          data.setDrawerOpen(false);
        }
      } else {
        data.setDrawerOpen(false);
        setActiveIncidentId(null);
      }
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectGraphNode = async (id: string | null) => {
    setSelectedGraphNode(id);
    data.setGraphDetail(null);
    const targetHash = buildUrlHash("graph", { nodeId: id });
    if (window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
  };

  const handleBootRetry = async () => {
    setBootRetrying(true);
    try {
      await data.loadOverview();
    } finally {
      setBootRetrying(false);
    }
  };

  if (authed === null || !authed) {
    return (
      <LoginScreen
        authed={authed}
        bootError={bootError}
        bootRetrying={bootRetrying}
        loginToken={loginToken}
        loginError={loginError}
        colorScheme={colorScheme}
        onToggleColorScheme={toggleColorScheme}
        onLoginTokenChange={setLoginToken}
        onLogin={handleLogin}
        onBootRetry={handleBootRetry}
        onSwitchToLogin={() => {
          setBootError(null);
          data.clearSensitiveState();
          setAuthed(false);
        }}
      />
    );
  }

  return (
    <div style={{ minHeight: "100vh", background: "var(--vigil-canvas)" }}>
      <AppTopbar
        overview={data.overview}
        sseState={sseState}
        aiMode={data.aiMode}
        aiModeUpdating={data.aiModeUpdating}
        autonomousMode={data.autonomousMode}
        autonomyUpdating={data.autonomyUpdating}
        paused={data.paused}
        colorScheme={colorScheme}
        onOpenAsk={data.openAskModal}
        onChangeAIMode={data.applyAIMode}
        onToggleAutonomous={data.handleToggleAutonomous}
        onKillSwitch={data.handleKillSwitch}
        onToggleColorScheme={toggleColorScheme}
        onLogout={handleLogout}
      />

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
                  data.incidentTabCount > 0 ? (
                    <span
                      className="vigil-tab-count"
                      data-tone={(data.overview?.critical_incidents || 0) > 0 ? "crit" : undefined}
                    >
                      {formatTabCount(data.incidentTabCount)}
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
                  data.actionableVulnCount > 0 ? (
                    <span className="vigil-tab-count" data-tone="warn">
                      {formatTabCount(data.actionableVulnCount)}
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
                  (data.cronSuspicious || 0) > 0 ? (
                    <span className="vigil-tab-count" data-tone="warn">
                      {formatTabCount(data.cronSuspicious || 0)}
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
              overview={data.overview}
              history={data.history}
              ports={data.ports}
              services={data.services}
              loading={data.overviewLoading}
              scanning={data.scanningOverview}
              onScan={data.handleOverviewScan}
              hunting={data.huntingOverview}
              onHunt={data.handleOverviewHunt}
              cleaning={data.cleaningDisk}
              onClean={async () => {
                if (data.cleaningDisk) return;
                data.setCleaningDisk(true);
                try {
                  const res = await api("/api/clean", { method: "POST", body: {}, timeoutMs: 120000 });
                  toast("Smart cleanup report ready", "ok");
                  await Promise.all([data.loadOverview(), data.loadIncidents()]);
                  const incId = res?.id || res?.incident?.id;
                  if (incId) {
                    navigateRoute("incidents", { incidentId: incId });
                    void data.openIncident(incId, true);
                  }
                } catch (err) {
                  data.handleApiError(err, "Smart cleanup failed");
                } finally {
                  data.setCleaningDisk(false);
                }
              }}
              onWork={data.handleOverviewWork}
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
                  overview={data.graphOverview}
                  nodeDetail={data.graphDetail}
                  overviewLoading={data.graphOverviewLoading}
                  overviewError={data.graphOverviewError}
                  nodeLoading={data.graphNodeLoading}
                  nodeError={data.graphNodeError}
                  selectedNodeId={selectedGraphNode}
                  onSelectNode={handleSelectGraphNode}
                  onRefresh={() => data.loadGraph()}
                  onOpenIncident={(id) => {
                    navigateRoute("incidents", { incidentId: id });
                    void data.openIncident(id, true);
                  }}
                  onUndoAction={data.handleUndoGraphAction}
                />
              </Suspense>
            )}
          </Tabs.Panel>

          <Tabs.Panel value="incidents">
            <IncidentsView
              incidents={data.incidents}
              loading={!data.incidentsLoaded}
              error={data.incidentsError}
              onRetry={() => data.loadIncidents()}
              filter={data.incidentFilter}
              onFilterChange={(f) => {
                data.setIncidentFilter(f);
                data.loadIncidents(f);
              }}
              onRefresh={() => data.loadIncidents()}
              activeDetail={data.activeIncidentDetail}
              drawerOpen={data.drawerOpen}
              onOpenIncident={(id) => data.openIncident(id, true)}
              onCloseDrawer={data.closeIncidentDrawer}
              onAction={data.handleIncidentAction}
              onAnalyze={data.handleAnalyzeIncident}
              resolvingIds={data.resolvingIds}
              resolvingActionById={data.resolvingActionById}
              analyzingIds={data.analyzingIds}
            />
          </Tabs.Panel>

          <Tabs.Panel value="vulns">
            <VulnsView
              vulns={data.vulns}
              loading={!data.vulnsLoaded}
              error={data.vulnsError}
              onRetry={() => data.loadVulns()}
              scanning={data.vulnScanning}
              onScan={data.handleVulnScan}
              onAction={data.handleVulnAction}
              onPlanPatch={data.handlePlanVulnPatch}
              onApplyPatch={data.handleApplyVulnPatch}
              onBulkAction={async (ids, act) => {
                let authAborted = false;
                try {
                  const res = await runSequentialBulkAction(ids, (id) =>
                    api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" })
                  );
                  if (res.authError) {
                    authAborted = true;
                    data.handleApiError(res.authError, "Session expired");
                    return;
                  }
                  const msg = formatBulkVulnToast(act, res);
                  toast(msg.text, msg.kind);
                } catch (err) {
                  data.handleApiError(err, "Bulk vulnerability update failed");
                } finally {
                  if (!authAborted) {
                    await Promise.all([data.loadVulns(), data.loadOverview()]);
                  }
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="cron">
            <CronView
              jobs={data.cronJobs}
              loading={!data.cronLoaded}
              error={data.cronError}
              nodes={data.nodes}
              onRefresh={() => data.loadCron()}
            />
          </Tabs.Panel>

          <Tabs.Panel value="nodes">
            <NodesView
              nodes={data.nodes}
              trustRules={data.trustRules}
              role={data.overview?.role || "solo"}
              loading={!data.nodesLoaded}
              error={data.nodesError}
              onRetry={() => data.loadNodesAndTrust()}
              onAddNode={() => {
                data.setNewNodeName("");
                data.setNewNodeCmd("");
                data.setNewNodeWarning("");
                data.setCopiedNodeCmd(false);
                data.setAddNodeOpen(true);
              }}
              onRepinNode={data.handleRepinNode}
              onUnquarantineNode={data.handleUnquarantineNode}
              onEditCloudBinding={data.handleEditCloudBinding}
              onCloudAction={data.handleCloudAction}
              onOpenInGraph={(nodeId) => {
                navigateRoute("graph", { nodeId });
              }}
              onAddTrust={() => {
                data.setTrustMatch("");
                data.setTrustNote("");
                data.setAddTrustOpen(true);
              }}
              onDeleteTrust={data.handleDeleteTrust}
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
                  provider={data.provider}
                  loading={!data.providersLoaded}
                  aiMode={data.aiMode}
                  aiModeUpdating={data.aiModeUpdating}
                  onChangeAIMode={data.applyAIMode}
                  testing={data.testingLLM}
                  onSave={data.handleSaveProviders}
                  onTest={data.handleTestProviders}
                />
              )}

              {settingsTab === "audit" && (
                <AuditView
                  actions={data.audit}
                  loading={!data.auditLoaded}
                  error={data.auditError}
                  onRetry={() => data.loadAudit()}
                  onConfirm={data.handleConfirmAudit}
                  onUndo={data.handleUndoAudit}
                />
              )}

              {settingsTab === "trace" && (
                <TraceView
                  events={data.trace}
                  paused={tracePaused}
                  onTogglePause={() => setTracePaused((p) => !p)}
                  onClear={() => data.setTrace([])}
                />
              )}
            </Stack>
          </Tabs.Panel>
        </Container>
      </Tabs>

      <AppModals toast={toast} data={data} />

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
