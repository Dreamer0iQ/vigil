import {
  ActionIcon,
  Alert,
  Button,
  Group,
  Menu,
  Paper,
  Skeleton,
  Stack,
  Table,
  Text,
  Tooltip,
} from "@mantine/core";
import {
  DotsThree,
  GearSix,
  Graph,
  Info,
  Key,
  Lock,
  Plus,
  Power,
  ShieldCheck,
  Trash,
  WarningCircle,
} from "@phosphor-icons/react";
import { fmtAgo, fmtRemaining } from "../api";
import { hasNodeCloudBinding } from "../utils/v052";

interface NodesViewProps {
  nodes: any[];
  trustRules: any[];
  role?: string;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onAddNode: () => void;
  onCloudAction: (nodeId: string, action: "firewall_lock" | "snap_off") => void;
  onRepinNode?: (nodeId: string) => void;
  onUnquarantineNode?: (nodeId: string) => void;
  onEditCloudBinding?: (node: any) => void;
  onOpenInGraph: (nodeId: string) => void;
  onAddTrust: () => void;
  onDeleteTrust: (id: string) => void;
}

function nodeDotColor(status?: string): string {
  switch ((status || "").toLowerCase()) {
    case "online":
      return "var(--vigil-ok)";
    case "tampered":
    case "offline":
      return "var(--vigil-crit)";
    default:
      return "var(--vigil-warn)";
  }
}

export function NodesView({
  nodes,
  trustRules,
  role = "solo",
  loading = false,
  error = null,
  onRetry,
  onAddNode,
  onCloudAction,
  onRepinNode,
  onUnquarantineNode,
  onEditCloudBinding,
  onOpenInGraph,
  onAddTrust,
  onDeleteTrust,
}: NodesViewProps) {
  const isHub = String(role || "solo").toLowerCase() === "hub";
  return (
    <Stack gap="md">
      {error && !loading && (
        <Alert variant="light" color="red" icon={<WarningCircle size={16} />} role="alert">
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Text size="xs">{error}</Text>
            {onRetry && (
              <Button size="xs" variant="default" onClick={onRetry}>
                Retry
              </Button>
            )}
          </Group>
        </Alert>
      )}
      {!isHub && (
        <Alert variant="light" color="gray" icon={<Info size={16} />} py="xs">
          <Text size="xs">
            Running in <Text span fw={600} className="mono">{role || "solo"}</Text> mode — switch to{" "}
            <Text span fw={600} className="mono">hub</Text> role (
            <Text span className="mono">vigil setup --role hub</Text>) to enroll remote nodes.
          </Text>
        </Alert>
      )}
      <Paper p={0} style={{ overflow: "hidden" }}>
        <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
          <Group gap="xs">
            <Text size="sm" fw={600}>Witness Nodes</Text>
            {loading ? (
              <Skeleton height={14} width={22} radius="xs" />
            ) : (
              <Text size="xs" c="dimmed" className="mono num">{nodes.length}</Text>
            )}
          </Group>
          <Tooltip
            label="Switch to hub role to join remote nodes"
            disabled={isHub}
            withArrow
          >
            <span>
              <Button
                variant="default"
                leftSection={<Plus size={14} />}
                disabled={!isHub}
                onClick={onAddNode}
              >
                Add Node
              </Button>
            </span>
          </Tooltip>
        </Group>
        <Table.ScrollContainer minWidth={640}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Node</Table.Th>
                <Table.Th w={110}>Status</Table.Th>
                <Table.Th>
                  <Tooltip label="Pinned Ed25519 public key fingerprint authenticating this node" withArrow>
                    <span style={{ textDecoration: "underline dotted", cursor: "help" }}>Ed25519 Pin</span>
                  </Tooltip>
                </Table.Th>
                <Table.Th w={110}>Heartbeat</Table.Th>
                <Table.Th>Cloud</Table.Th>
                <Table.Th w={110} style={{ textAlign: "right" }} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {loading ? (
                Array.from({ length: 3 }).map((_, idx) => (
                  <Table.Tr key={`node-skel-${idx}`}>
                    <Table.Td>
                      <Stack gap={6}>
                        <Skeleton height={12} width="55%" radius="xs" />
                        <Skeleton height={10} width="35%" radius="xs" />
                      </Stack>
                    </Table.Td>
                    <Table.Td><Skeleton height={12} width={64} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width="70%" radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={54} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={76} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={22} width={72} radius="xs" ml="auto" /></Table.Td>
                  </Table.Tr>
                ))
              ) : nodes.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={6}>
                    <Text size="xs" c="dimmed" ta="center" py="lg">No nodes enrolled.</Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                nodes.map((n) => {
                  const isDanger = n.status === "tampered" || n.status === "offline";
                  const hasCloudBinding = hasNodeCloudBinding(n);
                  return (
                    <Table.Tr key={n.id}>
                      <Table.Td>
                        <Text size="sm" fw={500} className="mono">{n.name}</Text>
                        <Text size="xs" c="dimmed" className="mono">{n.remote_addr || "local"}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <span className="vigil-inline-dot" style={{ background: nodeDotColor(n.status) }} />
                          <Text
                            size="xs"
                            fw={isDanger ? 500 : 400}
                            c={isDanger ? undefined : "dimmed"}
                            style={isDanger ? { color: "var(--vigil-crit)" } : undefined}
                          >
                            {n.status}
                          </Text>
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" className="mono" c="dimmed" title={n.pubkey_fp || "local"}>
                          {(n.pubkey_fp || "local").slice(0, 22)}
                        </Text>
                      </Table.Td>
                      <Table.Td className="mono num" c="dimmed">
                        <Text size="xs" c="dimmed" className="mono num">{fmtAgo(n.last_heartbeat)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" className="mono" c="dimmed">
                          {n.cloud_provider ? `${n.cloud_provider}:${n.cloud_instance_id || "—"}` : "—"}
                        </Text>
                      </Table.Td>
                      <Table.Td style={{ textAlign: "right" }}>
                        <Group gap={4} justify="flex-end" wrap="nowrap">
                          <Button
                            variant="subtle"
                            color="gray"
                            size="xs"
                            leftSection={<Graph size={13} />}
                            onClick={() => onOpenInGraph(n.id)}
                          >
                            Graph
                          </Button>
                          <Menu position="bottom-end" width={205}>
                            <Menu.Target>
                              <ActionIcon variant="subtle" color="gray" size="sm" aria-label={`Actions for ${n.name}`}>
                                <DotsThree size={16} weight="bold" />
                              </ActionIcon>
                            </Menu.Target>
                            <Menu.Dropdown>
                              {isHub && onRepinNode && (
                                <Menu.Item
                                  leftSection={<Key size={14} />}
                                  onClick={() => onRepinNode(n.id)}
                                >
                                  Re-pin binary hash
                                </Menu.Item>
                              )}
                              {onUnquarantineNode && String(n.status || "").toLowerCase() === "tampered" && (
                                <Menu.Item
                                  leftSection={<ShieldCheck size={14} />}
                                  onClick={() => onUnquarantineNode(n.id)}
                                >
                                  Unquarantine node
                                </Menu.Item>
                              )}
                              {onEditCloudBinding && (
                                <Menu.Item
                                  leftSection={<GearSix size={14} />}
                                  onClick={() => onEditCloudBinding(n)}
                                >
                                  Edit cloud binding
                                </Menu.Item>
                              )}
                              {((isHub && onRepinNode) ||
                                (onUnquarantineNode && String(n.status || "").toLowerCase() === "tampered") ||
                                onEditCloudBinding) && <Menu.Divider />}
                              {!hasCloudBinding && (
                                <Menu.Label>Bind cloud provider first</Menu.Label>
                              )}
                              <Menu.Item
                                color="red"
                                disabled={!hasCloudBinding}
                                leftSection={<Lock size={14} />}
                                onClick={() => onCloudAction(n.id, "firewall_lock")}
                              >
                                Cloud Firewall Lock
                              </Menu.Item>
                              <Menu.Item
                                color="red"
                                disabled={!hasCloudBinding}
                                leftSection={<Power size={14} />}
                                onClick={() => onCloudAction(n.id, "snap_off")}
                              >
                                Snapshot + Power Off
                              </Menu.Item>
                            </Menu.Dropdown>
                          </Menu>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  );
                })
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      </Paper>

      <Paper p={0} style={{ overflow: "hidden" }}>
        <Group justify="space-between" px="md" py="xs" style={{ borderBottom: "1px solid var(--vigil-border)" }}>
          <Group gap="xs">
            <Text size="sm" fw={600}>Trust Rules</Text>
            {loading ? (
              <Skeleton height={14} width={22} radius="xs" />
            ) : (
              <Text size="xs" c="dimmed" className="mono num">{trustRules.length}</Text>
            )}
          </Group>
          <Button variant="default" leftSection={<Plus size={14} />} onClick={onAddTrust}>
            Add Rule
          </Button>
        </Group>
        <Table.ScrollContainer minWidth={640}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th w={110}>Scope</Table.Th>
                <Table.Th>Match</Table.Th>
                <Table.Th>Note</Table.Th>
                <Table.Th w={110}>Expires</Table.Th>
                <Table.Th w={48} style={{ textAlign: "right" }} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {loading ? (
                Array.from({ length: 2 }).map((_, idx) => (
                  <Table.Tr key={`trust-skel-${idx}`}>
                    <Table.Td><Skeleton height={12} width={60} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width="45%" radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width="65%" radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={52} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={18} width={18} radius="xs" ml="auto" /></Table.Td>
                  </Table.Tr>
                ))
              ) : trustRules.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={5}>
                    <Text size="xs" c="dimmed" ta="center" py="lg">No active trust rules.</Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                trustRules.map((r) => (
                  <Table.Tr key={r.id}>
                    <Table.Td>
                      <Text size="xs" className="mono" c="dimmed">{r.scope}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" className="mono" fw={500}>{r.match_expr}</Text>
                    </Table.Td>
                    <Table.Td><Text size="xs" c="dimmed">{r.note || "—"}</Text></Table.Td>
                    <Table.Td className="mono num" c="dimmed">
                      <Text size="xs" c="dimmed" className="mono num">
                        {r.expires_at ? fmtRemaining(r.expires_at) : "never"}
                      </Text>
                    </Table.Td>
                    <Table.Td style={{ textAlign: "right" }}>
                      <ActionIcon variant="subtle" color="gray" size="sm" onClick={() => onDeleteTrust(r.id)} title="Delete rule" aria-label="Delete rule">
                        <Trash size={14} />
                      </ActionIcon>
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
