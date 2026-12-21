import { useState } from "react";
import {
  Badge,
  Button,
  Group,
  Paper,
  SegmentedControl,
  SimpleGrid,
  Skeleton,
  Stack,
  Table,
  Text,
  Tooltip,
} from "@mantine/core";
import {
  Broom,
  ClockCountdown,
  Crosshair,
  MagnifyingGlass,
  ShieldCheck,
  ShieldWarning,
} from "@phosphor-icons/react";
import { Sparkline } from "../components/Sparkline";
import { fmtBytes, fmtNum, fmtUSD, handleKeyboardActivate } from "../api";

interface OverviewViewProps {
  overview: any;
  history: any[];
  ports: any[];
  services: any[];
  loading?: boolean;
  onScan: () => void;
  scanning?: boolean;
  onHunt: () => void;
  hunting?: boolean;
  onClean?: () => void;
  cleaning?: boolean;
  onWork: () => void;
  onOpenGraph: () => void;
  onOpenIncidents?: () => void;
  onOpenVulns?: () => void;
}

export function OverviewView({
  overview,
  history,
  ports,
  services,
  loading = false,
  onScan,
  scanning = false,
  onHunt,
  hunting = false,
  onClean,
  cleaning = false,
  onWork,
  onOpenGraph,
  onOpenIncidents,
  onOpenVulns,
}: OverviewViewProps) {
  const [offenderKind, setOffenderKind] = useState("cpu");

  if (loading) {
    return (
      <Stack gap="md">
        {/* Survival Banner Skeleton */}
        <Paper p="md">
          <Group justify="space-between" wrap="wrap" gap="sm">
            <Stack gap={8} style={{ flex: 1, minWidth: 240 }}>
              <Group gap="xs">
                <Skeleton height={18} width={18} radius="xl" />
                <Skeleton height={14} width={150} radius="xs" />
              </Group>
              <Skeleton height={12} width="70%" maw={420} radius="xs" />
            </Stack>
            <Group gap="xs" wrap="wrap">
              <Skeleton height={28} width={68} radius="sm" />
              <Skeleton height={28} width={104} radius="sm" />
              <Skeleton height={28} width={92} radius="sm" />
              <Skeleton height={28} width={94} radius="sm" />
            </Group>
          </Group>
        </Paper>

        {/* KPI Strip Skeleton */}
        <SimpleGrid cols={{ base: 2, sm: 3, lg: 6 }} spacing="sm">
          {Array.from({ length: 6 }).map((_, idx) => (
            <Paper key={`ov-kpi-skel-${idx}`} p="sm">
              <Skeleton height={11} width="62%" radius="xs" />
              <Skeleton height={24} width="48%" mt={8} mb={8} radius="xs" />
              <Skeleton height={11} width="78%" radius="xs" />
            </Paper>
          ))}
        </SimpleGrid>

        {/* Sparklines Skeleton */}
        <SimpleGrid cols={{ base: 1, md: 3 }} spacing="sm">
          {Array.from({ length: 3 }).map((_, idx) => (
            <Paper key={`ov-spark-skel-${idx}`} p="sm">
              <Group justify="space-between" mb={8}>
                <Skeleton height={11} width={110} radius="xs" />
                <Skeleton height={14} width={52} radius="xs" />
              </Group>
              <Skeleton height={76} width="100%" radius="sm" />
              <Skeleton height={11} width="72%" mt={8} radius="xs" />
            </Paper>
          ))}
        </SimpleGrid>

        {/* Top Processes & Listening Ports Skeletons */}
        <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="sm">
          <Paper p={0} style={{ overflow: "hidden" }}>
            <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
              <Text size="sm" fw={600}>Top Processes</Text>
              <Skeleton height={24} width={120} radius="sm" />
            </Group>
            <Table.ScrollContainer minWidth={640}>
              <Table>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>PID</Table.Th>
                    <Table.Th>Process</Table.Th>
                    <Table.Th>User</Table.Th>
                    <Table.Th style={{ textAlign: "right" }}>Usage</Table.Th>
                    <Table.Th>Tag</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {Array.from({ length: 4 }).map((_, idx) => (
                    <Table.Tr key={`ov-proc-skel-${idx}`}>
                      <Table.Td><Skeleton height={12} width={44} radius="xs" /></Table.Td>
                      <Table.Td><Skeleton height={12} width="75%" radius="xs" /></Table.Td>
                      <Table.Td><Skeleton height={12} width={56} radius="xs" /></Table.Td>
                      <Table.Td><Skeleton height={12} width={48} radius="xs" ml="auto" /></Table.Td>
                      <Table.Td><Skeleton height={12} width={54} radius="xs" /></Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Paper>

          <Paper p={0} style={{ overflow: "hidden" }}>
            <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
              <Text size="sm" fw={600}>Listening Ports</Text>
              <Skeleton height={12} width={22} radius="xs" />
            </Group>
            <Table.ScrollContainer minWidth={640}>
              <Table>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Bind</Table.Th>
                    <Table.Th>Process / Service</Table.Th>
                    <Table.Th>Exposure</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {Array.from({ length: 4 }).map((_, idx) => (
                    <Table.Tr key={`ov-port-skel-${idx}`}>
                      <Table.Td><Skeleton height={12} width={96} radius="xs" /></Table.Td>
                      <Table.Td><Skeleton height={12} width="68%" radius="xs" /></Table.Td>
                      <Table.Td><Skeleton height={12} width={64} radius="xs" /></Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Table.ScrollContainer>
          </Paper>
        </SimpleGrid>

        {/* Services Skeleton */}
        <Paper p={0} style={{ overflow: "hidden" }}>
          <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
            <Text size="sm" fw={600}>Services</Text>
            <Skeleton height={12} width={22} radius="xs" />
          </Group>
          <Table.ScrollContainer minWidth={640}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Kind</Table.Th>
                  <Table.Th>State</Table.Th>
                  <Table.Th>User</Table.Th>
                  <Table.Th>Working Dir / Image</Table.Th>
                  <Table.Th style={{ textAlign: "right" }}>Restarts</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {Array.from({ length: 4 }).map((_, idx) => (
                  <Table.Tr key={`ov-svc-skel-${idx}`}>
                    <Table.Td><Skeleton height={12} width={110} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={60} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={64} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={52} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width="72%" radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={28} radius="xs" ml="auto" /></Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Paper>
      </Stack>
    );
  }

  const surv = overview?.survival || {};
  const status = String(overview?.status || surv?.status || "ok").toLowerCase();
  const isOk = status === "ok";
  const isCrit = status === "critical";

  const memTotal = Number(surv.mem_total_bytes) || 0;
  const memAvail = Number(surv.mem_avail_bytes) || 0;
  const memUsedPct = memTotal > 0 ? ((memTotal - memAvail) / memTotal) * 100 : 0;
  const swapTotal = Number(surv.swap_total_bytes) || 0;
  const swapUsed = Number(surv.swap_used_bytes) || 0;
  const swapPct = swapTotal > 0 ? (swapUsed / swapTotal) * 100 : 0;

  const cpuSeries = history.map((m) => Number(m.cpu_pct) || 0);
  const ramSeries = history.map((m) => (Number(m.mem_avail_bytes) || 0) / (1024 ** 3));
  const psiSeries = history.map((m) => Number(m?.psi?.mem?.full_avg10) || 0);

  const avg = (arr: number[]) =>
    arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : 0;

  const offenders: any[] =
    offenderKind === "mem"
      ? surv.top_mem || []
      : offenderKind === "io"
      ? surv.top_io || []
      : surv.top_cpu || [];

  const headline = isCrit
    ? "Survival pressure critical"
    : !isOk
    ? "Resource pressure elevated"
    : "System healthy";

  const borderColor = isCrit
    ? "var(--vigil-crit)"
    : !isOk
    ? "var(--vigil-warn)"
    : "var(--vigil-border)";

  return (
    <Stack gap="md">
      {/* Survival Banner */}
      <Paper p="md" style={{ borderColor }}>
        <Group justify="space-between" wrap="wrap" gap="sm">
          <Stack gap={4}>
            <Group gap="xs">
              {isOk ? (
                <ShieldCheck size={18} color="var(--vigil-ok)" weight="regular" />
              ) : (
                <ShieldWarning
                  size={18}
                  color={isCrit ? "var(--vigil-crit)" : "var(--vigil-warn)"}
                  weight="regular"
                />
              )}
              <Text fw={600} size="sm">
                {headline}
              </Text>
              {overview?.paused && (
                <Badge variant="light" color="red">
                  Agent paused
                </Badge>
              )}
            </Group>
            <Text size="xs" c="dimmed" className="mono num">
              Load {(Number(surv.load1) || 0).toFixed(2)} / {(Number(surv.load5) || 0).toFixed(2)} /{" "}
              {(Number(surv.load15) || 0).toFixed(2)} · Mem {memUsedPct.toFixed(1)}% · Disk{" "}
              {(Number(surv.disk_pct) || 0).toFixed(1)}% · Swap {swapPct.toFixed(1)}% · OOM{" "}
              {Number(surv.oom_kills_recent) || 0}
            </Text>
          </Stack>

          <Group gap="xs" wrap="wrap">
            <Button
              variant="subtle"
              color="gray"
              leftSection={<MagnifyingGlass size={14} />}
              loading={scanning}
              onClick={onScan}
            >
              Scan
            </Button>
            <Button
              variant="subtle"
              color="gray"
              leftSection={<Crosshair size={14} />}
              loading={hunting}
              onClick={onHunt}
            >
              Threat Hunt
            </Button>
            {onClean && (
              <Button
                variant="subtle"
                color="gray"
                leftSection={<Broom size={14} />}
                loading={cleaning}
                onClick={onClean}
              >
                Smart Cleanup
              </Button>
            )}
            <Button
              variant="subtle"
              color="gray"
              leftSection={<ClockCountdown size={14} />}
              onClick={onWork}
            >
              Quiet 30m
            </Button>
          </Group>
        </Group>
      </Paper>

      {/* KPI Strip */}
      <SimpleGrid cols={{ base: 2, sm: 3, lg: 6 }} spacing="sm">
        <Paper p="sm">
          <Text size="xs" c="dimmed">Exposed Ports</Text>
          <Text size="xl" fw={600} className="num" mt={2}>
            {fmtNum(overview?.exposed_ports)}
          </Text>
          <Text size="xs" c="dimmed" className="num">
            {fmtNum(overview?.open_proxy_count)} proxy · {fmtNum(overview?.ssrf_count)}{" "}
            <Tooltip label="Server-Side Request Forgery exposure to loopback/metadata services" withArrow>
              <span style={{ textDecoration: "underline dotted", cursor: "help" }}>SSRF</span>
            </Tooltip>
          </Text>
        </Paper>
        <Paper
          p="sm"
          className={onOpenIncidents ? "vigil-kpi-interactive" : undefined}
          role={onOpenIncidents ? "button" : undefined}
          tabIndex={onOpenIncidents ? 0 : undefined}
          onClick={onOpenIncidents}
          onKeyDown={onOpenIncidents ? (e) => handleKeyboardActivate(e, onOpenIncidents) : undefined}
        >
          <Text size="xs" c="dimmed">Active Incidents</Text>
          <Text size="xl" fw={600} className="num" mt={2}>
            {fmtNum(overview?.active_incidents)}
          </Text>
          <Text
            size="xs"
            className="num"
            c={overview?.critical_incidents > 0 ? undefined : "dimmed"}
            style={overview?.critical_incidents > 0 ? { color: "var(--vigil-crit)" } : undefined}
          >
            {fmtNum(overview?.critical_incidents)} critical
          </Text>
        </Paper>
        <Paper
          p="sm"
          className={onOpenVulns ? "vigil-kpi-interactive" : undefined}
          role={onOpenVulns ? "button" : undefined}
          tabIndex={onOpenVulns ? 0 : undefined}
          onClick={onOpenVulns}
          onKeyDown={onOpenVulns ? (e) => handleKeyboardActivate(e, onOpenVulns) : undefined}
        >
          <Text size="xs" c="dimmed">Open Vulns</Text>
          <Text size="xl" fw={600} className="num" mt={2}>
            {fmtNum(overview?.open_vulns)}
          </Text>
          <Text
            size="xs"
            className="num"
            c={overview?.kev_vulns > 0 ? undefined : "dimmed"}
            style={overview?.kev_vulns > 0 ? { color: "var(--vigil-warn)" } : undefined}
          >
            {fmtNum(overview?.kev_vulns)}{" "}
            <Tooltip label="Known Exploited Vulnerability (CISA KEV catalog)" withArrow>
              <span style={{ textDecoration: "underline dotted", cursor: "help" }}>KEV</span>
            </Tooltip>
          </Text>
        </Paper>
        <Paper
          p="sm"
          className="vigil-kpi-interactive"
          role="button"
          tabIndex={0}
          onClick={onOpenGraph}
          onKeyDown={(e) => handleKeyboardActivate(e, onOpenGraph)}
        >
          <Text size="xs" c="dimmed">Nodes Online</Text>
          <Text size="xl" fw={600} className="num" mt={2}>
            {fmtNum(overview?.online_nodes)}/{fmtNum(overview?.node_count)}
          </Text>
          <Text size="xs" c="dimmed">Open graph →</Text>
        </Paper>
        <Paper p="sm">
          <Text size="xs" c="dimmed">LLM Spend Today</Text>
          <Text size="xl" fw={600} className="num" mt={2}>
            {fmtUSD(overview?.daily_spend_usd)}
          </Text>
          <Text size="xs" c="dimmed" className="num">
            of {fmtUSD(overview?.daily_budget_usd)} budget
          </Text>
        </Paper>
        <Paper p="sm">
          <Text size="xs" c="dimmed">Prompt Cache Hit</Text>
          <Text size="xl" fw={600} className="num" mt={2}>
            {(Number(overview?.cache_hit_pct) || 0).toFixed(1)}%
          </Text>
          <Text size="xs" c="dimmed">input token savings</Text>
        </Paper>
      </SimpleGrid>

      {/* Sparklines */}
      <SimpleGrid cols={{ base: 1, md: 3 }} spacing="sm">
        <Paper p="sm">
          <Group justify="space-between" mb={6}>
            <Text size="xs" fw={500} c="dimmed">CPU Utilization</Text>
            <Text size="sm" fw={600} className="num mono">
              {(Number(surv.cpu_pct) || 0).toFixed(1)}%
            </Text>
          </Group>
          <Sparkline values={cpuSeries} fixedMax={100} stroke="var(--vigil-text)" />
          <Text size="xs" c="dimmed" className="mono num" mt={4}>
            min {(cpuSeries.length ? Math.min(...cpuSeries) : 0).toFixed(1)}% · avg{" "}
            {avg(cpuSeries).toFixed(1)}% · max{" "}
            {(cpuSeries.length ? Math.max(...cpuSeries) : 0).toFixed(1)}%
          </Text>
        </Paper>

        <Paper p="sm">
          <Group justify="space-between" mb={6}>
            <Text size="xs" fw={500} c="dimmed">RAM Available</Text>
            <Text size="sm" fw={600} className="num mono">
              {fmtBytes(memAvail)}
            </Text>
          </Group>
          <Sparkline values={ramSeries} fixedMax={null} stroke="var(--vigil-info)" />
          <Text size="xs" c="dimmed" className="mono num" mt={4}>
            min {(ramSeries.length ? Math.min(...ramSeries) : 0).toFixed(2)}G · avg{" "}
            {avg(ramSeries).toFixed(2)}G · max{" "}
            {(ramSeries.length ? Math.max(...ramSeries) : 0).toFixed(2)}G
          </Text>
        </Paper>

        <Paper p="sm">
          <Group justify="space-between" mb={6}>
            <Tooltip label="Linux Pressure Stall Information: % of time all tasks stalled waiting for memory (10s avg)" withArrow>
              <Text size="xs" fw={500} c="dimmed" style={{ textDecoration: "underline dotted", cursor: "help" }}>
                PSI Memory Full (avg10)
              </Text>
            </Tooltip>
            <Text size="sm" fw={600} className="num mono">
              {(Number(surv?.psi?.mem?.full_avg10) || 0).toFixed(2)}%
            </Text>
          </Group>
          <Sparkline values={psiSeries} fixedMax={null} stroke="var(--vigil-ok)" />
          <Text size="xs" c="dimmed" className="mono num" mt={4}>
            min {(psiSeries.length ? Math.min(...psiSeries) : 0).toFixed(2)}% · avg{" "}
            {avg(psiSeries).toFixed(2)}% · max{" "}
            {(psiSeries.length ? Math.max(...psiSeries) : 0).toFixed(2)}%
          </Text>
        </Paper>
      </SimpleGrid>

      {/* Offenders + Ports */}
      <SimpleGrid cols={{ base: 1, lg: 2 }} spacing="sm">
        <Paper p={0} style={{ overflow: "hidden" }}>
          <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
            <Text size="sm" fw={600}>Top Processes</Text>
            <SegmentedControl
              value={offenderKind}
              onChange={setOffenderKind}
              data={[
                { label: "CPU", value: "cpu" },
                { label: "RAM", value: "mem" },
                { label: "IO", value: "io" },
              ]}
            />
          </Group>
          <Table.ScrollContainer minWidth={640}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>PID</Table.Th>
                  <Table.Th>Process</Table.Th>
                  <Table.Th>User</Table.Th>
                  <Table.Th style={{ textAlign: "right" }}>Usage</Table.Th>
                  <Table.Th>Tag</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {offenders.length === 0 ? (
                  <Table.Tr>
                    <Table.Td colSpan={5}>
                      <Text size="xs" c="dimmed" ta="center" py="sm">No samples recorded.</Text>
                    </Table.Td>
                  </Table.Tr>
                ) : (
                  offenders.map((p) => (
                    <Table.Tr key={`${offenderKind}-${p.pid}`}>
                      <Table.Td className="mono num" c="dimmed">{p.pid}</Table.Td>
                      <Table.Td>
                        <Text size="xs" fw={500}>{p.name}</Text>
                        <Text size="xs" c="dimmed" className="mono" lineClamp={1}>{p.cmdline || ""}</Text>
                      </Table.Td>
                      <Table.Td className="mono" c="dimmed">{p.user || "—"}</Table.Td>
                      <Table.Td className="mono num" style={{ textAlign: "right" }}>
                        {offenderKind === "mem"
                          ? fmtBytes(p.rss_bytes)
                          : offenderKind === "io"
                          ? `${fmtBytes((p.read_bps || 0) + (p.write_bps || 0))}/s`
                          : `${(Number(p.cpu_pct) || 0).toFixed(1)}%`}
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed" className="mono">
                          {p.is_protected ? "protected" : p.is_interactive ? "ssh" : "—"}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                  ))
                )}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Paper>

        <Paper p={0} style={{ overflow: "hidden" }}>
          <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
            <Text size="sm" fw={600}>Listening Ports</Text>
            <Text size="xs" c="dimmed" className="mono num">{ports.length}</Text>
          </Group>
          <Table.ScrollContainer minWidth={640}>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Bind</Table.Th>
                  <Table.Th>Process / Service</Table.Th>
                  <Table.Th>Exposure</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {ports.length === 0 ? (
                  <Table.Tr>
                    <Table.Td colSpan={3}>
                      <Text size="xs" c="dimmed" ta="center" py="sm">No listening ports reported.</Text>
                    </Table.Td>
                  </Table.Tr>
                ) : (
                  ports.map((p, idx) => (
                    <Table.Tr key={`${p.proto}-${p.local_addr}-${p.port}-${idx}`}>
                      <Table.Td>
                        <Text size="xs" className="mono num">{p.local_addr}:{p.port}</Text>
                        <Text size="xs" c="dimmed" className="mono">{p.proto}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" fw={500}>{p.process_name || "—"}</Text>
                        <Text size="xs" c="dimmed" className="mono">{p.service || ""}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={6} wrap="wrap">
                          {p.public ? (
                            <Group gap={5} wrap="nowrap">
                              <span className="vigil-inline-dot" style={{ background: "var(--vigil-warn)" }} />
                              <Text size="xs" fw={500} style={{ color: "var(--vigil-warn)" }}>Public</Text>
                            </Group>
                          ) : (
                            <Text size="xs" c="dimmed">Local</Text>
                          )}
                          {p.is_proxy && (
                            <Text size="xs" c="dimmed" className="mono">proxy ×{p.proxy_fan_out || 0}</Text>
                          )}
                          {p.open_proxy && <Badge variant="light" color="red">Open proxy</Badge>}
                          {p.loopback_ssrf && <Badge variant="light" color="red">SSRF</Badge>}
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  ))
                )}
              </Table.Tbody>
            </Table>
          </Table.ScrollContainer>
        </Paper>
      </SimpleGrid>

      {/* Services summary */}
      <Paper p={0} style={{ overflow: "hidden" }}>
        <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
          <Text size="sm" fw={600}>Services</Text>
          <Text size="xs" c="dimmed" className="mono num">{services.length}</Text>
        </Group>
        <Table.ScrollContainer minWidth={640}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Kind</Table.Th>
                <Table.Th>State</Table.Th>
                <Table.Th>User</Table.Th>
                <Table.Th>Working Dir / Image</Table.Th>
                <Table.Th style={{ textAlign: "right" }}>Restarts</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {services.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={6}>
                    <Text size="xs" c="dimmed" ta="center" py="sm">No services reported.</Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                services.map((s) => {
                  const dotCol =
                    s.healthy && s.active
                      ? "var(--vigil-ok)"
                      : s.state === "restarting"
                      ? "var(--vigil-warn)"
                      : "var(--vigil-crit)";
                  return (
                    <Table.Tr key={`${s.kind}-${s.name}`}>
                      <Table.Td className="mono" fw={500}>{s.name}</Table.Td>
                      <Table.Td className="mono" c="dimmed">{s.kind}</Table.Td>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <span className="vigil-inline-dot" style={{ background: dotCol }} />
                          <Text size="xs" c="dimmed">{s.state}</Text>
                        </Group>
                      </Table.Td>
                      <Table.Td className="mono" c="dimmed">{s.user || "—"}</Table.Td>
                      <Table.Td className="mono" c="dimmed">{s.working_dir || s.image || "—"}</Table.Td>
                      <Table.Td className="mono num" style={{ textAlign: "right" }}>{s.restarts || 0}</Table.Td>
                    </Table.Tr>
                  );
                })
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      </Paper>
    </Stack>
  );
}
