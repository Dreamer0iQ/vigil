import { useCallback, useEffect, useRef, useState } from "react";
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
  Stack,
  Tabs,
  Text,
  TextInput,
  Textarea,
  useMantineColorScheme,
} from "@mantine/core";
import {
  Bug,
  ClockCounterClockwise,
  Cpu,
  Graph,
  HardDrives,
  Moon,
  Pulse,
  ShieldWarning,
  SignOut,
  SquaresFour,
  StopCircle,
  PlayCircle,
  Sun,
} from "@phosphor-icons/react";
import { api, ApiError, SSE_EVENTS } from "./api";
import { SentinelLogo } from "./components/SentinelLogo";
import { OverviewView } from "./views/OverviewView";
import { GraphView } from "./views/GraphView";
import { IncidentsView } from "./views/IncidentsView";
import { TraceView } from "./views/TraceView";
import { VulnsView } from "./views/VulnsView";
import { NodesView } from "./views/NodesView";
import { ProvidersView } from "./views/ProvidersView";
import { AuditView } from "./views/AuditView";

export function App() {
  const { colorScheme, toggleColorScheme } = useMantineColorScheme();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [loginToken, setLoginToken] = useState("");
  const [loginError, setLoginError] = useState("");
  const [tab, setTab] = useState("overview");
  const [toastMsg, setToastMsg] = useState<{ text: string; kind: "ok" | "err" } | null>(null);

  const [overview, setOverview] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [ports, setPorts] = useState<any[]>([]);
  const [services, setServices] = useState<any[]>([]);

  const [graphOverview, setGraphOverview] = useState<any>(null);
  const [selectedGraphNode, setSelectedGraphNode] = useState<string | null>(null);
  const [graphDetail, setGraphDetail] = useState<any>(null);

  const [incidents, setIncidents] = useState<any[]>([]);
  const [incidentFilter, setIncidentFilter] = useState("all");
  const [activeIncidentDetail, setActiveIncidentDetail] = useState<any>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const [trace, setTrace] = useState<any[]>([]);
  const [tracePaused, setTracePaused] = useState(false);
  const tracePausedRef = useRef(false);
  tracePausedRef.current = tracePaused;
  const [sseState, setSseState] = useState<"connecting" | "live" | "down">("connecting");

  const [vulns, setVulns] = useState<any[]>([]);
  const [vulnStatus, setVulnStatus] = useState("");
  const [vulnScanning, setVulnScanning] = useState(false);

  const [nodes, setNodes] = useState<any[]>([]);
  const [trustRules, setTrustRules] = useState<any[]>([]);
  const [provider, setProvider] = useState<any>(null);
  const [testingLLM, setTestingLLM] = useState(false);
  const [audit, setAudit] = useState<any[]>([]);
  const [paused, setPaused] = useState(false);

  // Modals
  const [askOpen, setAskOpen] = useState(false);
  const [askPrompt, setAskPrompt] = useState("");
  const [askAnswer, setAskAnswer] = useState("");
  const [askLoading, setAskLoading] = useState(false);

  const [addNodeOpen, setAddNodeOpen] = useState(false);
  const [newNodeName, setNewNodeName] = useState("");
  const [newNodeCmd, setNewNodeCmd] = useState("");

  const [addTrustOpen, setAddTrustOpen] = useState(false);
  const [trustScope, setTrustScope] = useState("port");
  const [trustMatch, setTrustMatch] = useState("");
  const [trustNote, setTrustNote] = useState("");

  const [confirmState, setConfirmState] = useState<{
    title: string;
    body: string;
    onConfirm: () => Promise<void>;
  } | null>(null);

  const toast = useCallback((text: string, kind: "ok" | "err" = "ok") => {
    setToastMsg({ text, kind });
    setTimeout(() => setToastMsg((cur) => (cur?.text === text ? null : cur)), 3200);
  }, []);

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
      setAuthed(true);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setAuthed(false);
    }
  }, []);

  const loadGraph = useCallback(async (nodeId?: string | null) => {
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
    } catch (err: any) {
      toast(err.message || "Failed to load graph", "err");
    }
  }, [selectedGraphNode, toast]);

  const loadIncidents = useCallback(async (f?: string) => {
    const useFilter = f ?? incidentFilter;
    const qs = useFilter && useFilter !== "all" ? `?filter=${encodeURIComponent(useFilter)}` : "";
    const list = await api(`/api/incidents${qs}`);
    setIncidents(Array.isArray(list) ? list : []);
  }, [incidentFilter]);

  const loadVulns = useCallback(async (s?: string) => {
    const useStatus = s ?? vulnStatus;
    const qs = useStatus ? `?status=${encodeURIComponent(useStatus)}` : "";
    const list = await api(`/api/vulns${qs}`);
    setVulns(Array.isArray(list) ? list : []);
  }, [vulnStatus]);

  const loadNodesAndTrust = useCallback(async () => {
    const [ns, ts] = await Promise.all([api("/api/nodes"), api("/api/trust")]);
    setNodes(Array.isArray(ns) ? ns : []);
    setTrustRules(Array.isArray(ts) ? ts : []);
  }, []);

  const loadProviders = useCallback(async () => {
    setProvider(await api("/api/providers"));
  }, []);

  const loadAudit = useCallback(async () => {
    const list = await api("/api/audit?limit=100");
    setAudit(Array.isArray(list) ? list : []);
  }, []);

  const openIncident = useCallback(async (id: string) => {
    try {
      const det = await api(`/api/incidents/${encodeURIComponent(id)}`);
      setActiveIncidentDetail(det);
      setDrawerOpen(true);
    } catch (err: any) {
      toast(err.message, "err");
    }
  }, [toast]);

  // Initial auth check + tab loading
  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    if (!authed) return;
    if (tab === "overview") loadOverview();
    if (tab === "graph") loadGraph();
    if (tab === "incidents") loadIncidents();
    if (tab === "vulns") loadVulns();
    if (tab === "nodes") loadNodesAndTrust();
    if (tab === "providers") loadProviders();
    if (tab === "audit") loadAudit();
  }, [authed, tab, loadOverview, loadGraph, loadIncidents, loadVulns, loadNodesAndTrust, loadProviders, loadAudit]);

  // Live SSE subscription
  useEffect(() => {
    if (!authed) return;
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
      if (type === "incident_created" || type === "incident_updated" || type === "node_online" || type === "node_offline") {
        if (tab === "graph") loadGraph();
        if (tab === "incidents") loadIncidents();
        if (tab === "nodes") loadNodesAndTrust();
        loadOverview();
      }
    };
    SSE_EVENTS.forEach((ev) => es.addEventListener(ev, onEv(ev)));
    return () => es.close();
  }, [authed, tab, loadGraph, loadIncidents, loadNodesAndTrust, loadOverview]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError("");
    try {
      await api("/api/login", { method: "POST", body: { token: loginToken.trim() } });
      setLoginToken("");
      setAuthed(true);
      await loadOverview();
    } catch (err: any) {
      setLoginError(err.message || "Invalid token");
    }
  };

  const handleLogout = async () => {
    try { await api("/api/logout", { method: "POST" }); } catch {}
    setAuthed(false);
  };

  const handleKillSwitch = async () => {
    try {
      const res = await api("/api/killswitch", { method: "POST", body: { action: paused ? "resume" : "stop" } });
      setPaused(Boolean(res.paused));
      toast(res.paused ? "Kill switch engaged — agent paused" : "Agent resumed", res.paused ? "err" : "ok");
    } catch (err: any) {
      toast(err.message, "err");
    }
  };

  const handleIncidentAction = async (action: string, inc: any) => {
    if (action === "cloud_lock" || action === "snap_off") {
      const nodeId = inc.node_id || overview?.node_name || "local";
      setConfirmState({
        title: action === "snap_off" ? "Snapshot + Power Off" : "Cloud Firewall Lock",
        body: `Execute ${action} on node ${nodeId} via out-of-band cloud controller?`,
        onConfirm: async () => {
          await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action } });
          toast(`${action} sent to ${nodeId}`, "ok");
        },
      });
      return;
    }
    try {
      if (action === "trust") {
        await api(`/api/incidents/${encodeURIComponent(inc.id)}/trust`, { method: "POST", body: { days: 30, note: "trusted from UI" } });
        toast("Added 30d trust rule", "ok");
      } else if (action === "mute") {
        await api(`/api/incidents/${encodeURIComponent(inc.id)}/mute`, { method: "POST", body: { hours: 24 } });
        toast("Incident muted for 24h", "ok");
      } else {
        await api(`/api/incidents/${encodeURIComponent(inc.id)}/resolve`, { method: "POST", body: { action } });
        toast(`Executed ${action}`, "ok");
      }
      await Promise.all([loadIncidents(), loadOverview(), openIncident(inc.id)]);
      if (tab === "graph") await loadGraph();
    } catch (err: any) {
      toast(err.message, "err");
    }
  };

  const handleSelectGraphNode = async (id: string | null) => {
    setSelectedGraphNode(id);
    await loadGraph(id);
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
                <ActionIcon variant="default" size="md" onClick={toggleColorScheme} title="Toggle theme">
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
              <Button type="submit" fullWidth variant="filled" color="gray.0" c="dark.9">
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
            <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
              <SentinelLogo size={22} />
              <Text fw={600} size="sm" style={{ letterSpacing: "-0.02em" }}>vigil</Text>
              <Text size="sm" c="dimmed">/</Text>
              <Text size="xs" className="mono" c="dimmed" truncate>{overview?.node_name || "local"}</Text>
              <Badge variant="light" color="gray">{overview?.role || "solo"}</Badge>
              {overview?.deploy_phase && overview.deploy_phase !== "normal" && (
                <Badge variant="light" color="yellow">{overview.deploy_phase}</Badge>
              )}
            </Group>

            <Group gap="xs" wrap="nowrap">
              <Group gap={6} visibleFrom="sm">
                <span className="vigil-status-dot" style={{ background: sseColor }} />
                <Text size="xs" c="dimmed" className="mono">
                  {sseState === "live" ? "Live" : sseState === "down" ? "Offline" : "Connecting"}
                </Text>
              </Group>
              <Button
                variant={paused ? "filled" : "light"}
                color="red"
                leftSection={paused ? <PlayCircle size={14} /> : <StopCircle size={14} />}
                onClick={handleKillSwitch}
              >
                {paused ? "RESUME" : "STOP"}
              </Button>
              <ActionIcon variant="default" size="md" onClick={toggleColorScheme} title="Toggle theme">
                {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              </ActionIcon>
              <ActionIcon variant="default" size="md" onClick={handleLogout} title="Sign out">
                <SignOut size={15} />
              </ActionIcon>
            </Group>
          </Group>
        </Container>
      </header>

      {/* Tabs */}
      <Tabs value={tab} onChange={(v) => setTab(v || "overview")}>
        <div className="vigil-tabbar">
          <Container size="xl">
            <Tabs.List>
              <Tabs.Tab value="overview" leftSection={<SquaresFour size={14} />}>Overview</Tabs.Tab>
              <Tabs.Tab value="graph" leftSection={<Graph size={14} />}>Graph</Tabs.Tab>
              <Tabs.Tab
                value="incidents"
                leftSection={<ShieldWarning size={14} />}
                rightSection={
                  (overview?.active_incidents || 0) > 0 ? (
                    <Badge size="xs" variant="light" color="red">{overview.active_incidents}</Badge>
                  ) : null
                }
              >
                Incidents
              </Tabs.Tab>
              <Tabs.Tab value="trace" leftSection={<Pulse size={14} />}>Live Trace</Tabs.Tab>
              <Tabs.Tab
                value="vulns"
                leftSection={<Bug size={14} />}
                rightSection={
                  (overview?.open_vulns || 0) > 0 ? (
                    <Badge size="xs" variant="light" color="yellow">{overview.open_vulns}</Badge>
                  ) : null
                }
              >
                Vulnerabilities
              </Tabs.Tab>
              <Tabs.Tab value="nodes" leftSection={<HardDrives size={14} />}>Nodes &amp; Security</Tabs.Tab>
              <Tabs.Tab value="providers" leftSection={<Cpu size={14} />}>Providers &amp; Budget</Tabs.Tab>
              <Tabs.Tab value="audit" leftSection={<ClockCounterClockwise size={14} />}>Audit</Tabs.Tab>
            </Tabs.List>
          </Container>
        </div>

        <Container size="xl" py="md">
          <Tabs.Panel value="overview">
            <OverviewView
              overview={overview}
              history={history}
              ports={ports}
              services={services}
              onScan={async () => {
                await api("/api/scan", { method: "POST" });
                toast("Scan triggered", "ok");
                loadOverview();
              }}
              onHunt={async () => {
                await api("/api/hunt", { method: "POST", body: {} });
                toast("Threat hunt finished", "ok");
                loadOverview();
                loadIncidents();
              }}
              onWork={async () => {
                await api("/api/work", { method: "POST", body: { minutes: 30 } });
                toast("Work quiet window enabled (30m)", "ok");
                loadOverview();
              }}
              onAsk={() => {
                setAskAnswer("");
                setAskOpen(true);
              }}
              onOpenGraph={() => setTab("graph")}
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
                setTab("incidents");
                openIncident(id);
              }}
              onUndoAction={async (id) => {
                try {
                  await api(`/api/audit/${encodeURIComponent(id)}/undo`, { method: "POST" });
                  toast("Action reverted", "ok");
                  await loadGraph();
                } catch (err: any) {
                  toast(err.message, "err");
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="incidents">
            <IncidentsView
              incidents={incidents}
              filter={incidentFilter}
              onFilterChange={(f) => {
                setIncidentFilter(f);
                loadIncidents(f);
              }}
              onRefresh={() => loadIncidents()}
              activeDetail={activeIncidentDetail}
              drawerOpen={drawerOpen}
              onOpenIncident={openIncident}
              onCloseDrawer={() => setDrawerOpen(false)}
              onAction={handleIncidentAction}
            />
          </Tabs.Panel>

          <Tabs.Panel value="trace">
            <TraceView
              events={trace}
              paused={tracePaused}
              onTogglePause={() => setTracePaused((p) => !p)}
              onClear={() => setTrace([])}
            />
          </Tabs.Panel>

          <Tabs.Panel value="vulns">
            <VulnsView
              vulns={vulns}
              statusFilter={vulnStatus}
              onStatusFilterChange={(s) => {
                setVulnStatus(s);
                loadVulns(s);
              }}
              scanning={vulnScanning}
              onScan={async () => {
                setVulnScanning(true);
                try {
                  const res = await api("/api/vulns/scan", { method: "POST" });
                  toast(`Scan complete (${res.count || 0} findings)`, "ok");
                  await Promise.all([loadVulns(), loadOverview()]);
                } catch (err: any) {
                  toast(err.message, "err");
                } finally {
                  setVulnScanning(false);
                }
              }}
              onAction={async (id, act) => {
                try {
                  await api(`/api/vulns/${encodeURIComponent(id)}/${act}`, { method: "POST" });
                  toast(`Vulnerability ${act}d`, "ok");
                  await Promise.all([loadVulns(), loadOverview()]);
                } catch (err: any) {
                  toast(err.message, "err");
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="nodes">
            <NodesView
              nodes={nodes}
              trustRules={trustRules}
              onAddNode={() => {
                setNewNodeName("");
                setNewNodeCmd("");
                setAddNodeOpen(true);
              }}
              onCloudAction={(nodeId, action) => {
                setConfirmState({
                  title: action === "snap_off" ? "Snapshot + Power Off" : "Cloud Firewall Lock",
                  body: `Execute ${action} on node ${nodeId} via out-of-band cloud API?`,
                  onConfirm: async () => {
                    await api(`/api/nodes/${encodeURIComponent(nodeId)}/cloud`, { method: "POST", body: { action } });
                    toast(`${action} dispatched to ${nodeId}`, "ok");
                  },
                });
              }}
              onOpenInGraph={(nodeId) => {
                setTab("graph");
                handleSelectGraphNode(nodeId);
              }}
              onAddTrust={() => {
                setTrustMatch("");
                setTrustNote("");
                setAddTrustOpen(true);
              }}
              onDeleteTrust={async (id) => {
                await api(`/api/trust/${encodeURIComponent(id)}`, { method: "DELETE" });
                toast("Trust rule removed", "ok");
                loadNodesAndTrust();
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="providers">
            <ProvidersView
              provider={provider}
              testing={testingLLM}
              onSave={async (payload) => {
                const res = await api("/api/providers", { method: "PUT", body: payload });
                setProvider(res);
                toast("Provider settings saved", "ok");
              }}
              onTest={async () => {
                setTestingLLM(true);
                try {
                  const res = await api("/api/providers/test", { method: "POST" });
                  toast(res.message || (res.ok ? "Connection OK" : "Test failed"), res.ok ? "ok" : "err");
                } catch (err: any) {
                  toast(err.message, "err");
                } finally {
                  setTestingLLM(false);
                }
              }}
            />
          </Tabs.Panel>

          <Tabs.Panel value="audit">
            <AuditView
              actions={audit}
              onConfirm={async (id) => {
                await api(`/api/audit/${encodeURIComponent(id)}/confirm`, { method: "POST" });
                toast("Change confirmed", "ok");
                loadAudit();
              }}
              onUndo={async (id) => {
                await api(`/api/audit/${encodeURIComponent(id)}/undo`, { method: "POST" });
                toast("Action reverted", "ok");
                loadAudit();
              }}
            />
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
              color="gray.0"
              c="dark.9"
              loading={askLoading}
              onClick={async () => {
                if (!askPrompt.trim()) return;
                setAskLoading(true);
                try {
                  const res = await api("/api/ask", { method: "POST", body: { prompt: askPrompt.trim() } });
                  setAskAnswer(res.answer || "(empty response)");
                } catch (err: any) {
                  toast(err.message, "err");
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
      <Modal opened={addNodeOpen} onClose={() => setAddNodeOpen(false)} title="Enroll Remote Node">
        <Stack gap="sm">
          <TextInput
            label="Node Name"
            placeholder="vps-edge-01"
            value={newNodeName}
            onChange={(e) => setNewNodeName(e.currentTarget.value)}
            classNames={{ input: "mono" }}
          />
          {newNodeCmd && (
            <>
              <Text size="xs" c="dimmed">Run on the remote server (15m one-time token):</Text>
              <Code block>{newNodeCmd}</Code>
            </>
          )}
          <Group justify="flex-end">
            <Button
              variant="filled"
              color="gray.0"
              c="dark.9"
              onClick={async () => {
                if (!newNodeName.trim()) return;
                try {
                  const res = await api("/api/nodes/token", { method: "POST", body: { name: newNodeName.trim() } });
                  setNewNodeCmd(res.command || "");
                } catch (err: any) {
                  toast(err.message, "err");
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
              color="gray.0"
              c="dark.9"
              onClick={async () => {
                if (!trustMatch.trim()) return;
                await api("/api/trust", { method: "POST", body: { scope: trustScope, match_expr: trustMatch.trim(), note: trustNote.trim(), days: 30 } });
                setAddTrustOpen(false);
                toast("Trust rule saved", "ok");
                loadNodesAndTrust();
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
              color="red"
              onClick={async () => {
                const fn = confirmState?.onConfirm;
                setConfirmState(null);
                if (fn) {
                  try { await fn(); } catch (err: any) { toast(err.message, "err"); }
                }
              }}
            >
              Execute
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
