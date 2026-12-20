import { useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Divider,
  Drawer,
  Group,
  Paper,
  SegmentedControl,
  Stack,
  Table,
  Text,
  TextInput,
} from "@mantine/core";
import {
  ArrowsClockwise,
  Check,
  DownloadSimple,
  MagnifyingGlass,
  Power,
  Prohibit,
  Shield,
  Snowflake,
  SpeakerSlash,
  Wrench,
} from "@phosphor-icons/react";
import { fmtAgo, fmtUSD, sevColor } from "../api";

interface IncidentsViewProps {
  incidents: any[];
  filter: string;
  onFilterChange: (f: string) => void;
  onRefresh: () => void;
  activeDetail: any;
  drawerOpen: boolean;
  onOpenIncident: (id: string) => void;
  onCloseDrawer: () => void;
  onAction: (action: string, incident: any) => void;
}

export function IncidentsView({
  incidents,
  filter,
  onFilterChange,
  onRefresh,
  activeDetail,
  drawerOpen,
  onOpenIncident,
  onCloseDrawer,
  onAction,
}: IncidentsViewProps) {
  const [search, setSearch] = useState("");
  const q = search.trim().toLowerCase();
  const rows = incidents.filter((inc) => {
    if (!q) return true;
    return (
      String(inc.title || "").toLowerCase().includes(q) ||
      String(inc.source || "").toLowerCase().includes(q) ||
      String(inc.node_id || "").toLowerCase().includes(q) ||
      String(inc.id || "").toLowerCase().includes(q)
    );
  });

  const inc = activeDetail?.incident;
  const steps: any[] = activeDetail?.agent_steps || [];
  const artifacts: any[] = activeDetail?.evidence || [];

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
            placeholder="Filter title, source, node…"
            leftSection={<MagnifyingGlass size={14} />}
            value={search}
            onChange={(e) => setSearch(e.currentTarget.value)}
            w={240}
          />
          <ActionIcon variant="default" size="md" onClick={onRefresh} title="Refresh incidents">
            <ArrowsClockwise size={15} />
          </ActionIcon>
        </Group>
      </Group>

      <Paper p={0}>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Severity</Table.Th>
              <Table.Th>Title</Table.Th>
              <Table.Th>Node</Table.Th>
              <Table.Th>Verdict</Table.Th>
              <Table.Th>Status</Table.Th>
              <Table.Th style={{ textAlign: "right" }}>Updated</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={6}>
                  <Text size="xs" c="dimmed" ta="center" py="md">No matching incidents.</Text>
                </Table.Td>
              </Table.Tr>
            ) : (
              rows.map((row) => (
                <Table.Tr
                  key={row.id}
                  style={{ cursor: "pointer" }}
                  onClick={() => onOpenIncident(row.id)}
                >
                  <Table.Td>
                    <Badge variant="light" color={sevColor(row.severity)}>
                      {row.severity}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" fw={500}>{row.title}</Text>
                    <Text size="xs" c="dimmed" className="mono">{row.source} · {row.id}</Text>
                  </Table.Td>
                  <Table.Td className="mono" c="dimmed">{row.node_id || "local"}</Table.Td>
                  <Table.Td>
                    <Badge
                      variant="light"
                      color={
                        row.verdict === "compromise"
                          ? "red"
                          : row.verdict === "attack"
                          ? "orange"
                          : row.verdict === "misconfig"
                          ? "yellow"
                          : row.verdict === "vuln_risk"
                          ? "blue"
                          : "gray"
                      }
                    >
                      {row.verdict || "pending"}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="dot" color={sevColor(row.status)}>
                      {row.status}
                    </Badge>
                  </Table.Td>
                  <Table.Td className="mono num" c="dimmed" style={{ textAlign: "right" }}>
                    {fmtAgo(row.updated_at || row.created_at)}
                  </Table.Td>
                </Table.Tr>
              ))
            )}
          </Table.Tbody>
        </Table>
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
                <Badge variant="dot" color={sevColor(inc.status)}>{inc.status}</Badge>
                <Badge
                  variant="light"
                  color={
                    inc.verdict === "compromise"
                      ? "red"
                      : inc.verdict === "attack"
                      ? "orange"
                      : inc.verdict === "misconfig"
                      ? "yellow"
                      : "blue"
                  }
                >
                  {inc.verdict || "pending"}
                </Badge>
              </Group>
              <Text size="md" fw={600}>{inc.title}</Text>
              <Text size="xs" c="dimmed" className="mono">
                {inc.id} · node={inc.node_id || "local"} · source={inc.source || "—"} · action={inc.recommended_action || "none"}
              </Text>
            </Stack>
          ) : null
        }
      >
        {inc && (
          <Stack gap="md">
            <Group gap="xs" wrap="wrap">
              <Button variant="filled" color="gray.0" c="dark.9" leftSection={<Wrench size={14} />} onClick={() => onAction("resolve", inc)}>
                Resolve
              </Button>
              <Button variant="default" leftSection={<Shield size={14} />} onClick={() => onAction("contain", inc)}>
                Contain
              </Button>
              <Button variant="light" color="yellow" leftSection={<Snowflake size={14} />} onClick={() => onAction("freeze", inc)}>
                Freeze
              </Button>
              <Button variant="default" leftSection={<Prohibit size={14} />} onClick={() => onAction("disable_service", inc)}>
                Disable
              </Button>
              <Button variant="default" leftSection={<Check size={14} />} onClick={() => onAction("trust", inc)}>
                Trust 30d
              </Button>
              <Button variant="default" leftSection={<SpeakerSlash size={14} />} onClick={() => onAction("mute", inc)}>
                Mute 24h
              </Button>
              <Button variant="light" color="red" leftSection={<Power size={14} />} onClick={() => onAction("cloud_lock", inc)}>
                Cloud Lock
              </Button>
              <Button variant="light" color="red" leftSection={<Power size={14} />} onClick={() => onAction("snap_off", inc)}>
                Snap+Off
              </Button>
              <Button
                component="a"
                href={`/api/incidents/${encodeURIComponent(inc.id)}/export?format=md`}
                variant="subtle"
                leftSection={<DownloadSimple size={14} />}
              >
                Export MD
              </Button>
              <Button
                component="a"
                href={`/api/incidents/${encodeURIComponent(inc.id)}/export?format=html`}
                variant="subtle"
                leftSection={<DownloadSimple size={14} />}
              >
                Export HTML
              </Button>
            </Group>

            <Divider />

            <div>
              <Text size="xs" fw={600} tt="uppercase" c="dimmed" mb={6}>Summary</Text>
              <Text size="sm">{inc.summary || "No summary recorded yet."}</Text>
            </div>

            {inc.proposed_plan && (
              <div>
                <Text size="xs" fw={600} tt="uppercase" c="dimmed" mb={6}>Proposed Plan</Text>
                <pre className="vigil-code-block">{inc.proposed_plan}</pre>
              </div>
            )}

            {inc.evidence && (
              <div>
                <Text size="xs" fw={600} tt="uppercase" c="dimmed" mb={6}>Raw Evidence</Text>
                <pre className="vigil-code-block">{inc.evidence}</pre>
              </div>
            )}

            <div>
              <Text size="xs" fw={600} tt="uppercase" c="dimmed" mb={6}>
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
                          <Badge variant="outline" color="gray">#{st.step_num}</Badge>
                          <Badge variant="outline" color="blue">{st.phase}</Badge>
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
                <Text size="xs" fw={600} tt="uppercase" c="dimmed" mb={6}>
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
