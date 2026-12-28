import { Badge, Button, Group, Paper, SimpleGrid, Stack, Text } from "@mantine/core";
import { ArrowCounterClockwise, CheckCircle, HardDrives, WarningCircle } from "@phosphor-icons/react";
import { fmtAgo, fmtTimeShort, fmtUptime, humanizeActionLabel, sevColor } from "../../api";
import { OutcomeIcon, ServiceIcon } from "./GraphNodes";
import {
  clip,
  formatActionSummary,
  InspectorItem,
  isGraphMitigationUndoable,
  TonePalette,
} from "./graphTypes";

interface GraphInspectorProps {
  inspected: InspectorItem | null;
  selectedNodeId: string | null;
  palette: TonePalette;
  onSelectNode: (id: string | null) => void;
  onInspect: (item: InspectorItem | null) => void;
  onOpenIncident: (incidentId: string) => void;
  onUndoAction: (actionId: string) => void;
}

export function GraphInspector({
  inspected,
  selectedNodeId,
  palette,
  onSelectNode,
  onInspect,
  onOpenIncident,
  onUndoAction,
}: GraphInspectorProps) {
  return (
    <Paper p="sm">
      {!inspected ? (
        <Group gap="xs">
          <HardDrives size={15} color="var(--vigil-subtle)" />
          <Text size="xs" c="dimmed">
            {selectedNodeId
              ? "Click any service, outcome group, or summary card to isolate its path and view individual events."
              : "Click any child node to open its service defense graph."}
          </Text>
        </Group>
      ) : inspected.kind === "node" ? (
        <Stack gap="xs">
          <Group justify="space-between">
            <Group gap="xs">
              <HardDrives size={16} />
              <Text size="sm" fw={600} className="mono">{inspected.data.name}</Text>
              <Badge variant="light" color={sevColor(inspected.data.status)}>
                {inspected.data.status}
              </Badge>
            </Group>
            {!selectedNodeId && (
              <Button variant="default" onClick={() => onSelectNode(inspected.data.id)}>
                Drill down
              </Button>
            )}
          </Group>
          <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs">
            <div>
              <Text size="xs" c="dimmed">Last Monitored</Text>
              <Text size="xs" className="mono num">{fmtAgo(inspected.data.last_monitored_at)} ({fmtTimeShort(inspected.data.last_monitored_at)})</Text>
            </div>
            <div>
              <Text size="xs" c="dimmed">Last Heartbeat</Text>
              <Text size="xs" className="mono num">{fmtAgo(inspected.data.last_heartbeat)}</Text>
            </div>
            <div>
              <Text size="xs" c="dimmed">Uptime</Text>
              <Text size="xs" className="mono num">{fmtUptime(inspected.data.uptime_sec)}</Text>
            </div>
            <div>
              <Text size="xs" c="dimmed">Ed2559 Pin</Text>
              <Text size="xs" className="mono">{clip(inspected.data.pubkey_fp || "local", 24)}</Text>
            </div>
          </SimpleGrid>
        </Stack>
      ) : inspected.kind === "service" ? (
        <Stack gap="sm">
          <Group gap="xs">
            <ServiceIcon name={inspected.data.name} />
            <Text size="sm" fw={600} className="mono">{inspected.data.name}</Text>
            <Text size="xs" c="dimmed" className="mono">{inspected.data.kind}</Text>
            <Group gap={5} wrap="nowrap">
              <span
                className="vigil-inline-dot"
                style={{ background: inspected.data.healthy && inspected.data.active ? palette.ok : palette.warn }}
              />
              <Text size="xs" c="dimmed">{inspected.data.state}</Text>
            </Group>
            {inspected.data.exposed && (
              <Text size="xs" fw={500} style={{ color: palette.warn }}>Public</Text>
            )}
          </Group>
          <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs">
            <div>
              <Text size="xs" c="dimmed">Last Monitored</Text>
              <Text size="xs" className="mono num">
                {fmtAgo(inspected.data.last_monitored_at)} ({fmtTimeShort(inspected.data.last_monitored_at)} UTC)
              </Text>
            </div>
            <div>
              <Text size="xs" c="dimmed">Ports</Text>
              <Text size="xs" className="mono num">
                {inspected.data.ports?.length ? inspected.data.ports.join(", ") : "none"}
              </Text>
            </div>
            <div>
              <Text size="xs" c="dimmed">User / Restarts</Text>
              <Text size="xs" className="mono num">
                {inspected.data.user || "—"} · {inspected.data.restarts || 0}
              </Text>
            </div>
            <div>
              <Text size="xs" c="dimmed">Working Dir / Image</Text>
              <Text size="xs" className="mono">{inspected.data.working_dir || inspected.data.image || "—"}</Text>
            </div>
          </SimpleGrid>
          {inspected.outcomes.length > 0 && (
            <Stack gap={6} pt="xs" style={{ borderTop: "1px solid var(--vigil-border)" }}>
              <Text size="xs" fw={500} c="dimmed">
                Attached outcome groups ({inspected.outcomes.length})
              </Text>
              <Group gap={6} wrap="wrap">
                {inspected.outcomes.map((g) => (
                  <Button
                    key={g.id}
                    variant="subtle"
                    color="gray"
                    size="xs"
                    leftSection={<OutcomeIcon icon={g.icon} color={palette[g.tone]} />}
                    onClick={() => onInspect({ kind: "outcome_group", group: g })}
                  >
                    {g.title}
                    {g.count > 1 && !g.title.includes(`(${g.count})`) ? ` ×${g.count}` : ""}
                  </Button>
                ))}
              </Group>
            </Stack>
          )}
        </Stack>
      ) : inspected.kind === "quiet_summary" ? (
        <Stack gap="xs">
          <Group justify="space-between">
            <Text size="sm" fw={600}>
              Healthy quiet services ({inspected.services.length})
            </Text>
            <Text size="xs" c="dimmed">Active, local, no open risks or mitigations</Text>
          </Group>
          <Group gap={6} wrap="wrap" style={{ maxHeight: 160, overflowY: "auto" }}>
            {inspected.services.map((sv) => (
              <span key={sv.id || sv.name} className="vigil-count-chip mono">
                {sv.name}
              </span>
            ))}
          </Group>
        </Stack>
      ) : inspected.group.items.length === 1 ? (
        // Single item in group -> clean direct inspector
        (() => {
          const single = inspected.group.items[0];
          if (single.kind === "mitigation") {
            const singleTitle =
              single.data.kind === "action"
                ? formatActionSummary(single.data.action_type, single.data.target, single.data.summary)
                : single.data.summary;
            return (
              <Group justify="space-between" wrap="wrap" gap="sm">
                <Stack gap={4}>
                  <Group gap="xs">
                    <CheckCircle size={16} color={palette.ok} />
                    <Text size="sm" fw={600}>{singleTitle}</Text>
                    <Badge variant="light" color={sevColor(single.data.status)}>{single.data.status}</Badge>
                  </Group>
                  <Text size="xs" c="dimmed" className="mono num">
                    {single.data.kind} · action={single.data.action_type ? humanizeActionLabel(single.data.action_type) : "—"} · target={single.data.target || "—"} ·{" "}
                    {fmtAgo(single.data.timestamp)} ({fmtTimeShort(single.data.timestamp)} UTC)
                  </Text>
                </Stack>
                <Group gap="xs">
                  {single.data.incident_id && (
                    <Button variant="default" onClick={() => onOpenIncident(single.data.incident_id)}>
                      Open Incident
                    </Button>
                  )}
                  {isGraphMitigationUndoable(single.data) && (
                    <Button
                      variant="light"
                      color="red"
                      leftSection={<ArrowCounterClockwise size={13} />}
                      onClick={() => onUndoAction(String(single.data.id).replace(/^act:/, ""))}
                    >
                      Undo 24h
                    </Button>
                  )}
                </Group>
              </Group>
            );
          }
          return (
            <Group justify="space-between" wrap="wrap" gap="sm">
              <Stack gap={4}>
                <Group gap="xs">
                  <WarningCircle size={16} color={palette.crit} />
                  <Text size="sm" fw={600}>{single.data.title}</Text>
                  <Badge variant="light" color={sevColor(single.data.severity)}>
                    {single.data.severity}
                  </Badge>
                </Group>
                <Text size="xs" c="dimmed" className="mono num">
                  {single.data.kind} · target={single.data.target || "—"} · recommended=
                  {single.data.recommended_action ? humanizeActionLabel(single.data.recommended_action) : "manual"} ·{" "}
                  {fmtAgo(single.data.timestamp)}
                </Text>
              </Stack>
              {single.data.incident_id && (
                <Button variant="default" onClick={() => onOpenIncident(single.data.incident_id)}>
                  Open Incident
                </Button>
              )}
            </Group>
          );
        })()
      ) : (
        // Aggregated group with multiple events -> clean scrollable clickable list
        <Stack gap="xs">
          <Group justify="space-between" wrap="wrap">
            <Group gap="xs">
              <OutcomeIcon icon={inspected.group.icon} color={palette[inspected.group.tone]} />
              <Text size="sm" fw={600}>{inspected.group.title}</Text>
              <span className="vigil-count-chip">{inspected.group.count} events</span>
              {inspected.group.subtitle && (
                <Text size="xs" c="dimmed" className="mono">{inspected.group.subtitle}</Text>
              )}
            </Group>
            <Text size="xs" c="dimmed" className="mono num">
              Latest {fmtAgo(inspected.group.latestTimestamp)}
            </Text>
          </Group>
          <Stack gap={4} style={{ maxHeight: 220, overflowY: "auto" }}>
            {inspected.group.items.slice(0, 60).map((item) => (
              <Group
                key={item.id}
                justify="space-between"
                wrap="nowrap"
                py={4}
                px={6}
                style={{ borderBottom: "1px solid var(--vigil-border-subtle)" }}
              >
                <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
                  <OutcomeIcon icon={item.cls.icon} color={palette[item.cls.tone]} />
                  <div style={{ minWidth: 0 }}>
                    <Text size="xs" fw={500} truncate>
                      {item.data.kind === "action"
                        ? formatActionSummary(item.data.action_type, item.data.target, item.data.summary)
                        : item.data.title || item.data.summary || item.cls.shortTitle}
                    </Text>
                    <Text size="xs" c="dimmed" className="mono" truncate>
                      {item.data.target || (item.data.action_type ? humanizeActionLabel(item.data.action_type) : "") || item.data.kind || "event"}
                      {item.data.severity ? ` · ${item.data.severity}` : ""}
                      {item.data.status ? ` · ${item.data.status}` : ""}
                    </Text>
                  </div>
                </Group>
                <Group gap="xs" wrap="nowrap" style={{ flexShrink: 0 }}>
                  <Text size="xs" c="dimmed" className="mono num">
                    {fmtAgo(item.data.timestamp)}
                  </Text>
                  {item.data.incident_id && (
                    <Button
                      variant="subtle"
                      color="gray"
                      size="xs"
                      onClick={() => onOpenIncident(item.data.incident_id)}
                    >
                      Open
                    </Button>
                  )}
                  {item.kind === "mitigation" && isGraphMitigationUndoable(item.data) && (
                    <Button
                      variant="subtle"
                      color="red"
                      size="xs"
                      onClick={() => onUndoAction(String(item.data.id).replace(/^act:/, ""))}
                    >
                      Undo
                    </Button>
                  )}
                </Group>
              </Group>
            ))}
            {inspected.group.items.length > 60 && (
              <Text size="xs" c="dimmed" ta="center" py={4}>
                Showing latest 60 of {inspected.group.items.length} events.
              </Text>
            )}
          </Stack>
        </Stack>
      )}
    </Paper>
  );
}
