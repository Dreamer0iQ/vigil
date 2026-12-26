import { useMemo, useState } from "react";
import {
  ActionIcon,
  Alert,
  Group,
  Paper,
  SegmentedControl,
  Select,
  Skeleton,
  Stack,
  Table,
  Text,
  TextInput,
  Tooltip,
  Button,
} from "@mantine/core";
import {
  ArrowsClockwise,
  Clock,
  MagnifyingGlass,
  WarningCircle,
} from "@phosphor-icons/react";

export interface CronJob {
  node_id: string;
  kind: string;
  source: string;
  schedule: string;
  user: string;
  command: string;
  file_path?: string;
  next_run?: string;
  suspicious: boolean;
  risk_reason?: string;
}

interface CronViewProps {
  jobs: CronJob[];
  loading?: boolean;
  error?: string | null;
  nodes?: any[];
  onRefresh: () => void;
}

type CronFilter = "all" | "suspicious";

export function CronView({
  jobs,
  loading = false,
  error = null,
  nodes = [],
  onRefresh,
}: CronViewProps) {
  const [filter, setFilter] = useState<CronFilter>("all");
  const [nodeFilter, setNodeFilter] = useState<string>("__all__");
  const [search, setSearch] = useState("");

  const nodeOptions = useMemo(() => {
    const ids = new Set<string>();
    for (const j of jobs) {
      if (j.node_id) ids.add(String(j.node_id));
    }
    for (const n of nodes) {
      const id = String(n?.id || n?.name || "").trim();
      if (id) ids.add(id);
    }
    const sorted = Array.from(ids).sort((a, b) => a.localeCompare(b));
    return [
      { label: "All nodes", value: "__all__" },
      ...sorted.map((id) => ({ label: id, value: id })),
    ];
  }, [jobs, nodes]);

  const suspiciousCount = useMemo(
    () => jobs.reduce((acc, j) => acc + (j.suspicious ? 1 : 0), 0),
    [jobs]
  );

  const filteredJobs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return jobs.filter((j) => {
      if (filter === "suspicious" && !j.suspicious) return false;
      if (nodeFilter !== "__all__" && String(j.node_id || "") !== nodeFilter) return false;
      if (!q) return true;
      return (
        String(j.command || "").toLowerCase().includes(q) ||
        String(j.source || "").toLowerCase().includes(q) ||
        String(j.schedule || "").toLowerCase().includes(q) ||
        String(j.user || "").toLowerCase().includes(q) ||
        String(j.node_id || "").toLowerCase().includes(q) ||
        String(j.file_path || "").toLowerCase().includes(q) ||
        String(j.risk_reason || "").toLowerCase().includes(q)
      );
    });
  }, [jobs, filter, nodeFilter, search]);

  return (
    <Stack gap="md">
      <Group justify="space-between" wrap="wrap" gap="sm">
        <Group gap="sm" wrap="wrap">
          <SegmentedControl
            value={filter}
            onChange={(val) => setFilter((val as CronFilter) || "all")}
            data={[
              {
                label: jobs.length > 0 ? `All (${jobs.length})` : "All",
                value: "all",
              },
              {
                label: suspiciousCount > 0 ? `Suspicious (${suspiciousCount})` : "Suspicious",
                value: "suspicious",
              },
            ]}
          />
          <Select
            aria-label="Filter scheduled jobs by node"
            value={nodeFilter}
            onChange={(val) => setNodeFilter(val || "__all__")}
            data={nodeOptions}
            allowDeselect={false}
            w={180}
          />
        </Group>

        <Group gap="xs" wrap="nowrap">
          <TextInput
            aria-label="Filter scheduled jobs"
            placeholder="Filter schedule, command, source…"
            leftSection={<MagnifyingGlass size={14} />}
            value={search}
            onChange={(e) => setSearch(e.currentTarget.value)}
            w={240}
          />
          <ActionIcon
            variant="subtle"
            color="gray"
            size="md"
            onClick={onRefresh}
            title="Refresh scheduled jobs"
            aria-label="Refresh scheduled jobs"
          >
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
            <Button size="xs" variant="default" onClick={onRefresh}>
              Retry
            </Button>
          </Group>
        </Alert>
      )}

      <Paper p={0} style={{ overflow: "hidden" }}>
        <Table.ScrollContainer minWidth={680}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th w={118}>Risk</Table.Th>
                <Table.Th w={128}>Node</Table.Th>
                <Table.Th w={84}>Kind</Table.Th>
                <Table.Th w={155}>Schedule</Table.Th>
                <Table.Th w={96}>User</Table.Th>
                <Table.Th>Command</Table.Th>
                <Table.Th w={180}>Source</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {loading ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <Table.Tr key={`cron-skel-${idx}`}>
                    <Table.Td><Skeleton height={12} width={72} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={78} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={44} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={108} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={54} radius="xs" /></Table.Td>
                    <Table.Td>
                      <Stack gap={6}>
                        <Skeleton height={12} width="78%" radius="xs" />
                        <Skeleton height={10} width="45%" radius="xs" />
                      </Stack>
                    </Table.Td>
                    <Table.Td><Skeleton height={12} width={110} radius="xs" /></Table.Td>
                  </Table.Tr>
                ))
              ) : filteredJobs.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={7}>
                    <Group justify="center" gap="xs" py="xl">
                      <Clock size={15} color="var(--vigil-subtle)" />
                      <Text size="xs" c="dimmed">
                        {error
                          ? "Unable to load scheduled jobs."
                          : "No matching cron jobs or systemd timers."}
                      </Text>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ) : (
                filteredJobs.map((job, idx) => (
                  <Table.Tr
                    key={`${job.node_id || "local"}:${job.kind}:${job.source}:${job.schedule}:${idx}`}
                  >
                    <Table.Td>
                      {job.suspicious ? (
                        <Tooltip
                          label={job.risk_reason || "Flagged by CronCollector risk heuristics"}
                          disabled={!job.risk_reason}
                          withArrow
                        >
                          <Group gap={6} wrap="nowrap" style={{ cursor: job.risk_reason ? "help" : "default" }}>
                            <span
                              className="vigil-inline-dot"
                              style={{ background: "var(--vigil-crit)" }}
                            />
                            <Text size="xs" fw={600} style={{ color: "var(--vigil-crit)" }}>
                              Suspicious
                            </Text>
                          </Group>
                        </Tooltip>
                      ) : (
                        <Group gap={6} wrap="nowrap">
                          <span
                            className="vigil-inline-dot"
                            style={{ background: "var(--vigil-subtle)" }}
                          />
                          <Text size="xs" c="dimmed">
                            Normal
                          </Text>
                        </Group>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" c="dimmed" truncate>
                        {job.node_id || "local"}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" c="dimmed">
                        {job.kind || "cron"}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" truncate title={job.next_run ? `Next: ${job.next_run}` : job.schedule}>
                        {job.schedule || "—"}
                      </Text>
                      {job.next_run && (
                        <Text size="xs" className="mono" c="dimmed" truncate>
                          next {job.next_run}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" c="dimmed" truncate>
                        {job.user || "root"}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" fw={job.suspicious ? 500 : 400} lineClamp={1} title={job.command}>
                        {job.command || "—"}
                      </Text>
                      {job.suspicious && job.risk_reason && (
                        <Text size="xs" style={{ color: "var(--vigil-crit)" }} lineClamp={1} title={job.risk_reason}>
                          {job.risk_reason}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text
                        size="xs"
                        className="mono"
                        c="dimmed"
                        truncate
                        title={job.file_path || job.source}
                      >
                        {job.source || job.file_path || "—"}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      </Paper>
    </Stack>
  );
}
