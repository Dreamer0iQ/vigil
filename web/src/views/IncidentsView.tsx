import { useEffect, useMemo, useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Divider,
  Drawer,
  Group,
  Menu,
  Paper,
  SegmentedControl,
  Skeleton,
  Stack,
  Table,
  Text,
  TextInput,
} from "@mantine/core";
import {
  ArrowsClockwise,
  CaretDown,
  CaretLeft,
  CaretRight,
  Check,
  DotsThree,
  DownloadSimple,
  Eye,
  MagnifyingGlass,
  Power,
  Prohibit,
  Shield,
  Snowflake,
  SpeakerSlash,
  WarningCircle,
  Wrench,
} from "@phosphor-icons/react";
import { fmtAgo, fmtUSD, handleKeyboardActivate, humanizeActionLabel, humanizeIncidentTitle, isIncidentResolutionDisabled, isIncidentResolvable, sevColor } from "../api";
import { GroupedIncident, groupIncidents } from "../utils/v050";

interface IncidentsViewProps {
  incidents: any[];
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  filter: string;
  onFilterChange: (f: string) => void;
  onRefresh: () => void;
  activeDetail: any;
  drawerOpen: boolean;
  onOpenIncident: (id: string) => void;
  onCloseDrawer: () => void;
  onAction: (action: string, incident: any) => void | Promise<void>;
  onAnalyze?: (incident: any) => void | Promise<void>;
  resolvingIds?: Set<string>;
  resolvingActionById?: Record<string, string>;
  analyzingIds?: ReadonlySet<string>;
}

const PAGE_SIZE = 25;

function severityDotColor(sev?: string): string {
  switch ((sev || "").toLowerCase()) {
    case "critical":
    case "compromise":
      return "var(--vigil-crit)";
    case "high":
    case "attack":
      return "var(--vigil-warn)";
    case "medium":
    case "warn":
    case "warning":
      return "var(--vigil-info)";
    default:
      return "var(--vigil-subtle)";
  }
}

function verdictTextColor(verdict?: string): string | undefined {
  switch ((verdict || "").toLowerCase()) {
    case "compromise":
      return "var(--vigil-crit)";
    case "attack":
      return "var(--vigil-warn)";
    default:
      return undefined;
  }
}

function statusDotColor(status?: string): string {
  switch ((status || "").toLowerCase()) {
    case "open":
    case "resolving":
      return "var(--vigil-crit)";
    case "resolved":
    case "contained":
      return "var(--vigil-ok)";
    default:
      return "var(--vigil-subtle)";
  }
}

export function IncidentsView({
  incidents,
  loading = false,
  error = null,
  onRetry,
  filter,
  onFilterChange,
  onRefresh,
  activeDetail,
  drawerOpen,
  onOpenIncident,
  onCloseDrawer,
  onAction,
  onAnalyze,
  resolvingIds: externalResolvingIds,
  resolvingActionById: externalResolvingActionById,
  analyzingIds,
}: IncidentsViewProps) {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [localResolvingIds, setLocalResolvingIds] = useState<Set<string>>(() => new Set());
  const [localResolvingActionById, setLocalResolvingActionById] = useState<Record<string, string>>({});

  const resolvingIds = externalResolvingIds ?? localResolvingIds;
  const resolvingActionById = externalResolvingActionById ?? localResolvingActionById;

  const runAction = async (action: string, incident: any) => {
    const id = incident?.id ? String(incident.id) : "";
    const isResolveAction =
      action === "resolve" ||
      action === "contain" ||
      action === "freeze" ||
      action === "disable_service";
    if (isResolveAction && isIncidentResolutionDisabled(incident?.status, id, resolvingIds)) {
      return;
    }
    if (externalResolvingIds) {
      await onAction(action, incident);
      return;
    }
    if (isResolveAction && id) {
      setLocalResolvingIds((prev) => {
        const next = new Set(prev);
        next.add(id);
        return next;
      });
      setLocalResolvingActionById((prev) => ({ ...prev, [id]: action }));
    }
    try {
      await onAction(action, incident);
    } finally {
      if (isResolveAction && id) {
        setLocalResolvingIds((prev) => {
          if (!prev.has(id)) return prev;
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
        setLocalResolvingActionById((prev) => {
          if (!(id in prev)) return prev;
          const next = { ...prev };
          delete next[id];
          return next;
        });
      }
    }
  };

  const groupedRows = useMemo<GroupedIncident[]>(() => {
    const q = search.trim().toLowerCase();
    const filtered = incidents.filter((inc) => {
      if (!q) return true;
      return (
        String(inc.title || "").toLowerCase().includes(q) ||
        humanizeIncidentTitle(inc).toLowerCase().includes(q) ||
        String(inc.source || "").toLowerCase().includes(q) ||
        String(inc.node_id || "").toLowerCase().includes(q) ||
        String(inc.id || "").toLowerCase().includes(q) ||
        String(inc.fingerprint || "").toLowerCase().includes(q)
      );
    });

    return groupIncidents(filtered);
  }, [incidents, search]);

  const totalPages = Math.max(1, Math.ceil(groupedRows.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);

  useEffect(() => {
    setPage(1);
  }, [filter, search]);

  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return groupedRows.slice(start, start + PAGE_SIZE);
  }, [groupedRows, safePage]);

  const showStatusCol = filter !== "open";
  const inc = activeDetail?.incident;
  const steps: any[] = activeDetail?.agent_steps || [];
  const artifacts: any[] = activeDetail?.evidence || [];
  const drawerResolveDisabled = inc
    ? isIncidentResolutionDisabled(inc.status, inc.id, resolvingIds, inc)
    : true;
  const drawerInFlightAction = inc?.id ? resolvingActionById[String(inc.id)] : undefined;
  const drawerAnalyzing = Boolean(inc?.id && analyzingIds?.has(String(inc.id)));
  const drawerAnalyzeDisabled =
    !inc ||
    String(inc.status || "").trim().toLowerCase() !== "open" ||
    Boolean(inc.id && resolvingIds.has(String(inc.id))) ||
    drawerAnalyzing;

  const startIdx = groupedRows.length === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1;
  const endIdx = Math.min(safePage * PAGE_SIZE, groupedRows.length);

  return (
    <Stack gap="md">
      <Group justify="space-between" wrap="wrap" gap="sm">
        <SegmentedControl
          value={filter}
          onChange={onFilterChange}
          data={[
            { label: "All", value: "all" },
            { label: "Open", value: "open" },
            { label: "Critical", value: "critical" },
            { label: "Compromise", value: "compromise" },
          ]}
        />
        <Group gap="xs">
          <TextInput
            aria-label="Filter incidents"
            placeholder="Filter title, source, node…"
            leftSection={<MagnifyingGlass size={14} />}
            value={search}
            onChange={(e) => setSearch(e.currentTarget.value)}
            w={240}
          />
          <ActionIcon variant="subtle" color="gray" size="md" onClick={onRefresh} title="Refresh incidents" aria-label="Refresh incidents">
            <ArrowsClockwise size={15} />
          </ActionIcon>
        </Group>
      </Group>

      {error && !loading && (
        <Alert
          variant="light"
          color="red"
          icon={<WarningCircle size={16} />}
          role="alert"
        >
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Text size="xs">{error}</Text>
            <Button size="xs" variant="default" onClick={onRetry || onRefresh}>
              Retry
            </Button>
          </Group>
        </Alert>
      )}

      <Paper p={0} style={{ overflow: "hidden" }}>
        <Table.ScrollContainer minWidth={640}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th w={104}>Severity</Table.Th>
                <Table.Th>Incident</Table.Th>
                <Table.Th w={128}>Node</Table.Th>
                <Table.Th w={116}>Verdict</Table.Th>
                {showStatusCol && <Table.Th w={106}>Status</Table.Th>}
                <Table.Th w={94} style={{ textAlign: "right" }}>Updated</Table.Th>
                <Table.Th w={44} style={{ textAlign: "right" }} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {loading ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <Table.Tr key={`inc-skel-${idx}`}>
                    <Table.Td><Skeleton height={12} width={64} radius="xs" /></Table.Td>
                    <Table.Td>
                      <Stack gap={6}>
                        <Skeleton height={12} width="68%" radius="xs" />
                        <Skeleton height={10} width="38%" radius="xs" />
                      </Stack>
                    </Table.Td>
                    <Table.Td><Skeleton height={12} width={76} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={68} radius="xs" /></Table.Td>
                    {showStatusCol && <Table.Td><Skeleton height={12} width={58} radius="xs" /></Table.Td>}
                    <Table.Td><Skeleton height={12} width={48} radius="xs" ml="auto" /></Table.Td>
                    <Table.Td><Skeleton height={18} width={18} radius="xs" ml="auto" /></Table.Td>
                  </Table.Tr>
                ))
              ) : pagedRows.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={showStatusCol ? 7 : 6}>
                    <Text size="xs" c="dimmed" ta="center" py="xl">
                      {error ? "Unable to load incidents." : "No matching incidents."}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                pagedRows.map(({ key, latest: row, count, ids }) => {
                  const vColor = verdictTextColor(row.verdict);
                  const rowResolveDisabled = isIncidentResolutionDisabled(row.status, row.id, resolvingIds, row);
                  const rowTitle = humanizeIncidentTitle(row);
                  const rowResolving = Boolean(row.id && resolvingIds.has(String(row.id)));
                  const rowAnalyzing = Boolean(row.id && analyzingIds?.has(String(row.id)));
                  const rowAnalyzeDisabled =
                    String(row.status || "").trim().toLowerCase() !== "open" ||
                    rowResolving ||
                    rowAnalyzing;
                  const groupSummary =
                    count > 1
                      ? `${count} historical rows with same fingerprint (${row.fingerprint || "—"}) — latest ${row.id || "—"}`
                      : undefined;
                  return (
                    <Table.Tr
                      key={key}
                      role="button"
                      tabIndex={0}
                      style={{ cursor: "pointer" }}
                      onClick={() => onOpenIncident(row.id)}
                      onKeyDown={(e) => handleKeyboardActivate(e, () => onOpenIncident(row.id), { selfOnly: true })}
                    >
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <span
                            className="vigil-inline-dot"
                            style={{ background: severityDotColor(row.severity) }}
                          />
                          <Text
                            size="xs"
                            fw={row.severity === "critical" || row.severity === "high" ? 500 : 400}
                            style={{
                              color:
                                row.severity === "critical"
                                  ? "var(--vigil-crit)"
                                  : row.severity === "high"
                                  ? "var(--vigil-warn)"
                                  : "var(--vigil-muted)",
                            }}
                          >
                            {row.severity || "info"}
                          </Text>
                        </Group>
                      </Table.Td>

                      <Table.Td>
                        <Group gap={8} wrap="nowrap">
                          <Text size="sm" fw={500} title={rowTitle !== row.title ? row.title : undefined} truncate>
                            {rowTitle}
                          </Text>
                          {count > 1 && (
                            <span
                              className="vigil-count-chip"
                              title={
                                ids.length > 1
                                  ? `${groupSummary} (${ids.join(", ")})`
                                  : groupSummary
                              }
                            >
                              ×{count}
                            </span>
                          )}
                        </Group>
                        <Text size="xs" c="dimmed" className="mono" truncate>
                          {row.source || "detector"}
                          {count > 1 && row.id ? ` · ${row.id}` : ""}
                          {row.recommended_action && row.recommended_action !== "none"
                            ? ` · ${
                                String(row.source || "").trim().toLowerCase() === "threat_hunt" &&
                                row.recommended_action === "resolve" &&
                                !isIncidentResolvable(row)
                                  ? "Manual review"
                                  : humanizeActionLabel(row.recommended_action)
                              }`
                            : ""}
                        </Text>
                      </Table.Td>

                      <Table.Td>
                        <Text size="xs" className="mono" c="dimmed" truncate>
                          {row.node_id || "local"}
                        </Text>
                      </Table.Td>

                      <Table.Td>
                        <Text
                          size="xs"
                          fw={vColor ? 500 : 400}
                          c={vColor ? undefined : "dimmed"}
                          style={vColor ? { color: vColor } : undefined}
                        >
                          {row.verdict || "pending"}
                        </Text>
                      </Table.Td>

                      {showStatusCol && (
                        <Table.Td>
                          <Group gap={6} wrap="nowrap">
                            <span
                              className="vigil-inline-dot"
                              style={{ background: statusDotColor(row.status) }}
                            />
                            <Text size="xs" c="dimmed">
                              {row.status || "open"}
                            </Text>
                          </Group>
                        </Table.Td>
                      )}

                      <Table.Td className="mono num" c="dimmed" style={{ textAlign: "right" }}>
                        <Text size="xs" c="dimmed" className="mono num">
                          {fmtAgo(row.updated_at || row.created_at)}
                        </Text>
                      </Table.Td>

                      <Table.Td
                        style={{ textAlign: "right" }}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Menu position="bottom-end" width={200}>
                          <Menu.Target>
                            <ActionIcon variant="subtle" color="gray" size="sm" loading={rowResolving || rowAnalyzing} aria-label="Incident actions">
                              <DotsThree size={16} weight="bold" />
                            </ActionIcon>
                          </Menu.Target>
                          <Menu.Dropdown>
                            {count > 1 && row.id && (
                              <>
                                <Menu.Label className="mono">
                                  {row.id} (latest of {count})
                                </Menu.Label>
                                <Menu.Divider />
                              </>
                            )}
                            <Menu.Item
                              leftSection={<Eye size={14} />}
                              onClick={() => onOpenIncident(row.id)}
                            >
                              Inspect details
                            </Menu.Item>
                            {onAnalyze && (
                              <Menu.Item
                                leftSection={<MagnifyingGlass size={14} />}
                                disabled={rowAnalyzeDisabled}
                                onClick={() => void onAnalyze(row)}
                              >
                                {rowAnalyzing ? "Analyzing…" : "Analyze (LLM)"}
                              </Menu.Item>
                            )}
                            <Menu.Divider />
                            <Menu.Item
                              leftSection={<Wrench size={14} />}
                              disabled={rowResolveDisabled}
                              onClick={() => void runAction("resolve", row)}
                            >
                              Resolve
                            </Menu.Item>
                            <Menu.Item
                              leftSection={<Shield size={14} />}
                              disabled={rowResolveDisabled}
                              onClick={() => void runAction("contain", row)}
                            >
                              Contain
                            </Menu.Item>
                            <Menu.Item
                              leftSection={<Check size={14} />}
                              onClick={() => void runAction("trust", row)}
                            >
                              Trust 30d
                            </Menu.Item>
                            <Menu.Item
                              leftSection={<SpeakerSlash size={14} />}
                              onClick={() => void runAction("mute", row)}
                            >
                              Mute 24h
                            </Menu.Item>
                          </Menu.Dropdown>
                        </Menu>
                      </Table.Td>
                    </Table.Tr>
                  );
                })
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>

        {groupedRows.length > 0 && (
          <Group
            justify="space-between"
            px="md"
            py="xs"
            style={{ borderTop: "1px solid var(--vigil-border)" }}
          >
            <Text size="xs" c="dimmed" className="num">
              Showing {startIdx}–{endIdx} of {groupedRows.length} unique{" "}
              {groupedRows.length === 1 ? "incident" : "incidents"}
              {incidents.length !== groupedRows.length
                ? ` (${incidents.length} total events)`
                : ""}
            </Text>

            {totalPages > 1 && (
              <Group gap="xs">
                <Button
                  variant="subtle"
                  color="gray"
                  size="xs"
                  leftSection={<CaretLeft size={13} />}
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Prev
                </Button>
                <Text size="xs" c="dimmed" className="num">
                  {safePage} / {totalPages}
                </Text>
                <Button
                  variant="subtle"
                  color="gray"
                  size="xs"
                  rightSection={<CaretRight size={13} />}
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                >
                  Next
                </Button>
              </Group>
            )}
          </Group>
        )}
      </Paper>

      <Drawer
        opened={drawerOpen && !!inc}
        onClose={onCloseDrawer}
        position="right"
        size="lg"
        title={
          inc ? (
            <Stack gap={4}>
              <Group gap="xs">
                <Badge variant="light" color={sevColor(inc.severity)}>{inc.severity}</Badge>
                <Text size="xs" c="dimmed">{inc.status}</Text>
                <Text size="xs" c="dimmed">·</Text>
                <Text
                  size="xs"
                  fw={verdictTextColor(inc.verdict) ? 500 : 400}
                  c={verdictTextColor(inc.verdict) ? undefined : "dimmed"}
                  style={verdictTextColor(inc.verdict) ? { color: verdictTextColor(inc.verdict) } : undefined}
                >
                  {inc.verdict || "pending"}
                </Text>
              </Group>
              <Text size="md" fw={600}>{humanizeIncidentTitle(inc)}</Text>
              <Text size="xs" c="dimmed" className="mono">
                {inc.id} · {inc.node_id || "local"} · {inc.source || "—"}
              </Text>
              {inc.title && humanizeIncidentTitle(inc) !== String(inc.title).trim() && (
                <Text size="xs" c="dimmed" className="mono">
                  Original: {inc.title}
                </Text>
              )}
            </Stack>
          ) : null
        }
      >
        {inc && (
          <Stack gap="md">
            <Group gap="xs" justify="space-between" wrap="wrap">
              <Group gap="xs">
                <Button
                  variant="filled"
                  className="vigil-btn-primary"
                  leftSection={<Wrench size={14} />}
                  disabled={drawerResolveDisabled}
                  loading={drawerInFlightAction === "resolve"}
                  onClick={() => void runAction("resolve", inc)}
                >
                  Resolve
                </Button>
                <Button
                  variant="default"
                  leftSection={<Shield size={14} />}
                  disabled={drawerResolveDisabled}
                  loading={drawerInFlightAction === "contain"}
                  onClick={() => void runAction("contain", inc)}
                >
                  Contain
                </Button>
                {onAnalyze && (
                  <Button
                    variant="default"
                    leftSection={<MagnifyingGlass size={14} />}
                    disabled={drawerAnalyzeDisabled}
                    loading={drawerAnalyzing}
                    onClick={() => void onAnalyze(inc)}
                  >
                    Analyze (LLM)
                  </Button>
                )}
                <Button
                  variant="default"
                  leftSection={<SpeakerSlash size={14} />}
                  onClick={() => void runAction("mute", inc)}
                >
                  Mute 24h
                </Button>
              </Group>

              <Menu position="bottom-end" width={200}>
                <Menu.Target>
                  <Button variant="subtle" color="gray" rightSection={<CaretDown size={13} />}>
                    More actions
                  </Button>
                </Menu.Target>
                <Menu.Dropdown>
                  <Menu.Label>Remediation</Menu.Label>
                  <Menu.Item leftSection={<Snowflake size={14} />} disabled={drawerResolveDisabled} onClick={() => void runAction("freeze", inc)}>
                    Freeze process
                  </Menu.Item>
                  <Menu.Item leftSection={<Prohibit size={14} />} disabled={drawerResolveDisabled} onClick={() => void runAction("disable_service", inc)}>
                    Disable service
                  </Menu.Item>
                  <Menu.Item leftSection={<Check size={14} />} onClick={() => void runAction("trust", inc)}>
                    Trust for 30d
                  </Menu.Item>
                  <Menu.Divider />
                  <Menu.Label>Out-of-band</Menu.Label>
                  <Menu.Item color="red" leftSection={<Power size={14} />} onClick={() => void runAction("firewall_lock", inc)}>
                    Cloud Firewall Lock
                  </Menu.Item>
                  <Menu.Item color="red" leftSection={<Power size={14} />} onClick={() => void runAction("snap_off", inc)}>
                    Snapshot + Power Off
                  </Menu.Item>
                  <Menu.Divider />
                  <Menu.Label>Export</Menu.Label>
                  <Menu.Item
                    component="a"
                    href={`/api/incidents/${encodeURIComponent(inc.id)}/export?format=md`}
                    leftSection={<DownloadSimple size={14} />}
                  >
                    Export Markdown
                  </Menu.Item>
                  <Menu.Item
                    component="a"
                    href={`/api/incidents/${encodeURIComponent(inc.id)}/export?format=html`}
                    leftSection={<DownloadSimple size={14} />}
                  >
                    Export HTML
                  </Menu.Item>
                </Menu.Dropdown>
              </Menu>
            </Group>

            <Divider />

            <div>
              <Text size="xs" fw={600} c="dimmed" mb={6}>Summary</Text>
              <Text size="sm">{inc.summary || "No summary recorded yet."}</Text>
            </div>

            {inc.proposed_plan && (
              <div>
                <Text size="xs" fw={600} c="dimmed" mb={6}>Proposed Plan</Text>
                <pre className="vigil-code-block">{inc.proposed_plan}</pre>
              </div>
            )}

            {inc.evidence && (
              <div>
                <Text size="xs" fw={600} c="dimmed" mb={6}>Raw Evidence</Text>
                <pre className="vigil-code-block">{inc.evidence}</pre>
              </div>
            )}

            <div>
              <Text size="xs" fw={600} c="dimmed" mb={6}>
                Agent Steps ({steps.length})
              </Text>
              {steps.length === 0 ? (
                <Text size="xs" c="dimmed">No LLM agent steps recorded.</Text>
              ) : (
                <Stack gap="xs">
                  {steps.map((st) => (
                    <Paper key={st.id || st.step_num} p="xs">
                      <Group justify="space-between" mb={4}>
                        <Group gap="xs">
                          <Text size="xs" c="dimmed" className="mono">#{st.step_num}</Text>
                          <Text size="xs" fw={500} style={{ color: "var(--vigil-info)" }}>{st.phase}</Text>
                          {st.tool_name && <Text size="xs" className="mono" fw={600}>{st.tool_name}</Text>}
                        </Group>
                        <Text size="xs" c="dimmed" className="mono num">
                          {st.duration_ms || 0}ms · {fmtUSD(st.cost_usd, 5)} · {(st.tokens_in || 0) + (st.tokens_out || 0)} tok
                        </Text>
                      </Group>
                      {st.reasoning && <Text size="xs" mb={4}>{st.reasoning}</Text>}
                      {st.tool_args && <pre className="vigil-code-block">{st.tool_args}</pre>}
                    </Paper>
                  ))}
                </Stack>
              )}
            </div>

            {artifacts.length > 0 && (
              <div>
                <Text size="xs" fw={600} c="dimmed" mb={6}>
                  Forensic Artifacts ({artifacts.length})
                </Text>
                <Stack gap={6}>
                  {artifacts.map((a) => (
                    <Paper key={a.id} p="xs">
                      <Text size="xs" fw={600} className="mono">{a.kind}</Text>
                      <Text size="xs" c="dimmed" className="mono">{a.path}</Text>
                      {a.summary && <Text size="xs" mt={2}>{a.summary}</Text>}
                    </Paper>
                  ))}
                </Stack>
              </div>
            )}
          </Stack>
        )}
      </Drawer>
    </Stack>
  );
}
