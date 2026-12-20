import {
  ActionIcon,
  Badge,
  Button,
  Code,
  Group,
  Paper,
  Stack,
  Table,
  Text,
} from "@mantine/core";
import {
  Graph,
  Lock,
  Plus,
  Power,
  Trash,
} from "@phosphor-icons/react";
import { fmtAgo, fmtRemaining, sevColor } from "../api";

interface NodesViewProps {
  nodes: any[];
  trustRules: any[];
  onAddNode: () => void;
  onCloudAction: (nodeId: string, action: "firewall_lock" | "snap_off") => void;
  onOpenInGraph: (nodeId: string) => void;
  onAddTrust: () => void;
  onDeleteTrust: (id: string) => void;
}

export function NodesView({
  nodes,
  trustRules,
  onAddNode,
  onCloudAction,
  onOpenInGraph,
  onAddTrust,
  onDeleteTrust,
}: NodesViewProps) {
  return (
    <Stack gap="md">
      <Paper p={0}>
        <Group justify="space-between" px="sm" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
          <Group gap="xs">
            <Text size="sm" fw={600}>Witness Nodes</Text>
            <Text size="xs" c="dimmed" className="mono">{nodes.length}</Text>
          </Group>
          <Button
            variant="filled"
            color="gray.0"
            c="dark.9"
            leftSection={<Plus size={14} />}
            onClick={onAddNode}
          >
            Add Node
          </Button>
        </Group>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Node</Table.Th>
              <Table.Th>Status</Table.Th>
              <Table.Th>Ed25519 Pin</Table.Th>
              <Table.Th>Heartbeat</Table.Th>
              <Table.Th>Cloud</Table.Th>
              <Table.Th style={{ textAlign: "right" }}>Actions</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {nodes.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={6}>
                  <Text size="xs" c="dimmed" ta="center" py="md">No nodes enrolled.</Text>
                </Table.Td>
              </Table.Tr>
            ) : (
              nodes.map((n) => (
                <Table.Tr key={n.id}>
                  <Table.Td>
                    <Text size="xs" fw={600} className="mono">{n.name}</Text>
                    <Text size="xs" c="dimmed" className="mono">{n.remote_addr || "local"}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="dot" color={sevColor(n.status)}>{n.status}</Badge>
                  </Table.Td>
                  <Table.Td>
                    <Code>{(n.pubkey_fp || "local").slice(0, 24)}</Code>
                  </Table.Td>
                  <Table.Td className="mono num" c="dimmed">
                    {fmtAgo(n.last_heartbeat)}
                  </Table.Td>
                  <Table.Td className="mono" c="dimmed">
                    {n.cloud_provider ? `${n.cloud_provider}:${n.cloud_instance_id || "—"}` : "—"}
                  </Table.Td>
                  <Table.Td style={{ textAlign: "right" }}>
                    <Group gap={6} justify="flex-end" wrap="nowrap">
                      <Button variant="default" leftSection={<Graph size={13} />} onClick={() => onOpenInGraph(n.id)}>
                        Graph
                      </Button>
                      <Button variant="light" color="red" leftSection={<Lock size={13} />} onClick={() => onCloudAction(n.id, "firewall_lock")}>
                        Lock
                      </Button>
                      <Button variant="light" color="red" leftSection={<Power size={13} />} onClick={() => onCloudAction(n.id, "snap_off")}>
                        Snap+Off
                      </Button>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))
            )}
          </Table.Tbody>
        </Table>
      </Paper>

      <Paper p={0}>
        <Group justify="space-between" px="sm" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
          <Group gap="xs">
            <Text size="sm" fw={600}>Trust Rules (TTL)</Text>
            <Text size="xs" c="dimmed" className="mono">{trustRules.length}</Text>
          </Group>
          <Button variant="default" leftSection={<Plus size={14} />} onClick={onAddTrust}>
            Add Rule
          </Button>
        </Group>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Scope</Table.Th>
              <Table.Th>Match</Table.Th>
              <Table.Th>Note</Table.Th>
              <Table.Th>Expires</Table.Th>
              <Table.Th style={{ textAlign: "right" }}>Remove</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {trustRules.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={5}>
                  <Text size="xs" c="dimmed" ta="center" py="md">No active trust rules.</Text>
                </Table.Td>
              </Table.Tr>
            ) : (
              trustRules.map((r) => (
                <Table.Tr key={r.id}>
                  <Table.Td><Badge variant="light" color={r.scope === "ssh_key" ? "blue" : "gray"}>{r.scope}</Badge></Table.Td>
                  <Table.Td><Code>{r.match_expr}</Code></Table.Td>
                  <Table.Td><Text size="xs" c="dimmed">{r.note || "—"}</Text></Table.Td>
                  <Table.Td className="mono num" c="dimmed">
                    {r.expires_at ? fmtRemaining(r.expires_at) : "never"}
                  </Table.Td>
                  <Table.Td style={{ textAlign: "right" }}>
                    <ActionIcon variant="subtle" color="red" onClick={() => onDeleteTrust(r.id)} title="Delete rule">
                      <Trash size={14} />
                    </ActionIcon>
                  </Table.Td>
                </Table.Tr>
              ))
            )}
          </Table.Tbody>
        </Table>
      </Paper>
    </Stack>
  );
}
