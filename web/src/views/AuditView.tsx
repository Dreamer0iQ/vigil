import { ActionIcon, Group, Menu, Paper, Skeleton, Table, Text, Tooltip } from "@mantine/core";
import { ArrowCounterClockwise, Check, DotsThree } from "@phosphor-icons/react";
import { fmtAgo, fmtRemaining, humanizeActionLabel } from "../api";

interface AuditViewProps {
  actions: any[];
  loading?: boolean;
  onConfirm: (id: string) => void;
  onUndo: (id: string) => void;
}

function actionDotColor(status?: string): string {
  switch ((status || "").toLowerCase()) {
    case "confirmed":
      return "var(--vigil-ok)";
    case "applied":
      return "var(--vigil-info)";
    case "reverted":
    case "undone":
      return "var(--vigil-subtle)";
    case "failed":
      return "var(--vigil-crit)";
    default:
      return "var(--vigil-subtle)";
  }
}

export function AuditView({ actions, loading = false, onConfirm, onUndo }: AuditViewProps) {
  return (
    <Paper p={0} style={{ overflow: "hidden" }}>
      <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
        <Text size="sm" fw={600}>Reversible Action Journal</Text>
        {loading ? (
          <Skeleton height={14} width={22} radius="xs" />
        ) : (
          <Text size="xs" c="dimmed" className="mono num">{actions.length}</Text>
        )}
      </Group>
      <Table.ScrollContainer minWidth={640}>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Action</Table.Th>
              <Table.Th>Target</Table.Th>
              <Table.Th w={115}>Node</Table.Th>
              <Table.Th w={105}>Status</Table.Th>
              <Table.Th w={130}>
                <Tooltip label="Auto-rollback deadline unless confirmed before expiry" withArrow>
                  <span style={{ textDecoration: "underline dotted", cursor: "help" }}>Dead-man</span>
                </Tooltip>
              </Table.Th>
              <Table.Th w={90}>Time</Table.Th>
              <Table.Th w={48} style={{ textAlign: "right" }} />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {loading ? (
              Array.from({ length: 4 }).map((_, idx) => (
                <Table.Tr key={`audit-skel-${idx}`}>
                  <Table.Td><Skeleton height={12} width="70%" radius="xs" /></Table.Td>
                  <Table.Td><Skeleton height={12} width="65%" radius="xs" /></Table.Td>
                  <Table.Td><Skeleton height={12} width={68} radius="xs" /></Table.Td>
                  <Table.Td><Skeleton height={12} width={62} radius="xs" /></Table.Td>
                  <Table.Td><Skeleton height={12} width={54} radius="xs" /></Table.Td>
                  <Table.Td><Skeleton height={12} width={48} radius="xs" /></Table.Td>
                  <Table.Td><Skeleton height={18} width={18} radius="xs" ml="auto" /></Table.Td>
                </Table.Tr>
              ))
            ) : actions.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={7}>
                  <Text size="xs" c="dimmed" ta="center" py="lg">No remediation actions recorded.</Text>
                </Table.Td>
              </Table.Tr>
            ) : (
              actions.map((a) => {
                const applied = a.status === "applied";
                const undoable = a.status === "applied" || a.status === "confirmed";
                return (
                  <Table.Tr key={a.id}>
                    <Table.Td>
                      <Text size="xs" fw={500} title={a.action_type || undefined}>
                        {humanizeActionLabel(a.action_type)}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" c="dimmed">{a.target || "—"}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" c="dimmed">{a.node_id || "local"}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        <span className="vigil-inline-dot" style={{ background: actionDotColor(a.status) }} />
                        <Text size="xs" c="dimmed">{a.status}</Text>
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      {applied && a.deadman_expires_at ? (
                        <Text size="xs" className="mono num" style={{ color: "var(--vigil-warn)" }}>
                          {fmtRemaining(a.deadman_expires_at)}
                        </Text>
                      ) : (
                        <Text size="xs" c="dimmed">—</Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono num" c="dimmed">{fmtAgo(a.created_at)}</Text>
                    </Table.Td>
                    <Table.Td style={{ textAlign: "right" }}>
                      {(applied || undoable) && (
                        <Menu position="bottom-end" width={165}>
                          <Menu.Target>
                            <ActionIcon variant="subtle" color="gray" size="sm" aria-label="Action controls">
                              <DotsThree size={16} weight="bold" />
                            </ActionIcon>
                          </Menu.Target>
                          <Menu.Dropdown>
                            {applied && (
                              <Menu.Item leftSection={<Check size={14} />} onClick={() => onConfirm(a.id)}>
                                Keep change
                              </Menu.Item>
                            )}
                            {undoable && (
                              <Menu.Item color="red" leftSection={<ArrowCounterClockwise size={14} />} onClick={() => onUndo(a.id)}>
                                Undo (24h)
                              </Menu.Item>
                            )}
                          </Menu.Dropdown>
                        </Menu>
                      )}
                    </Table.Td>
                  </Table.Tr>
                );
              })
            )}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    </Paper>
  );
}
