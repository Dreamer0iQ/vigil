import { Badge, Button, Code, Group, Paper, Table, Text } from "@mantine/core";
import { ArrowCounterClockwise, Check } from "@phosphor-icons/react";
import { fmtAgo, fmtRemaining, sevColor } from "../api";

interface AuditViewProps {
  actions: any[];
  onConfirm: (id: string) => void;
  onUndo: (id: string) => void;
}

export function AuditView({ actions, onConfirm, onUndo }: AuditViewProps) {
  return (
    <Paper p={0}>
      <Group justify="space-between" px="sm" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
        <Text size="sm" fw={600}>Reversible Action Journal</Text>
        <Badge variant="outline" color="gray">{actions.length}</Badge>
      </Group>
      <Table>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Action</Table.Th>
            <Table.Th>Target</Table.Th>
            <Table.Th>Node</Table.Th>
            <Table.Th>Status</Table.Th>
            <Table.Th>Dead-Man&apos;s Switch</Table.Th>
            <Table.Th>Time</Table.Th>
            <Table.Th style={{ textAlign: "right" }}>Controls</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {actions.length === 0 ? (
            <Table.Tr>
              <Table.Td colSpan={7}>
                <Text size="xs" c="dimmed" ta="center" py="md">No remediation actions recorded.</Text>
              </Table.Td>
            </Table.Tr>
          ) : (
            actions.map((a) => {
              const applied = a.status === "applied";
              const undoable = a.status === "applied" || a.status === "confirmed";
              return (
                <Table.Tr key={a.id}>
                  <Table.Td><Code>{a.action_type}</Code></Table.Td>
                  <Table.Td className="mono">{a.target || "—"}</Table.Td>
                  <Table.Td className="mono" c="dimmed">{a.node_id || "local"}</Table.Td>
                  <Table.Td>
                    <Badge variant="dot" color={sevColor(a.status)}>{a.status}</Badge>
                  </Table.Td>
                  <Table.Td className="mono num">
                    {applied && a.deadman_expires_at ? (
                      <Badge variant="outline" color="yellow">{fmtRemaining(a.deadman_expires_at)}</Badge>
                    ) : (
                      <Text size="xs" c="dimmed">—</Text>
                    )}
                  </Table.Td>
                  <Table.Td className="mono num" c="dimmed">{fmtAgo(a.created_at)}</Table.Td>
                  <Table.Td style={{ textAlign: "right" }}>
                    <Group gap={6} justify="flex-end" wrap="nowrap">
                      {applied && (
                        <Button
                          variant="filled"
                          color="gray.0"
                          c="dark.9"
                          leftSection={<Check size={13} />}
                          onClick={() => onConfirm(a.id)}
                        >
                          Keep Change
                        </Button>
                      )}
                      {undoable && (
                        <Button
                          variant="outline"
                          color="red"
                          leftSection={<ArrowCounterClockwise size={13} />}
                          onClick={() => onUndo(a.id)}
                        >
                          Undo 24h
                        </Button>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              );
            })
          )}
        </Table.Tbody>
      </Table>
    </Paper>
  );
}
