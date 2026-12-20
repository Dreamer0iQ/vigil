import { Badge, Button, Group, Paper, SegmentedControl, Stack, Table, Text } from "@mantine/core";
import { ArrowCounterClockwise, Check, MagnifyingGlass, Prohibit } from "@phosphor-icons/react";
import { sevColor } from "../api";

interface VulnsViewProps {
  vulns: any[];
  statusFilter: string;
  onStatusFilterChange: (s: string) => void;
  onScan: () => void;
  scanning: boolean;
  onAction: (id: string, act: "quarantine" | "restore" | "accept") => void;
}

export function VulnsView({
  vulns,
  statusFilter,
  onStatusFilterChange,
  onScan,
  scanning,
  onAction,
}: VulnsViewProps) {
  return (
    <Stack gap="md">
      <Group justify="space-between" wrap="wrap" gap="sm">
        <SegmentedControl
          value={statusFilter}
          onChange={onStatusFilterChange}
          data={[
            { label: "All", value: "" },
            { label: "Open", value: "open" },
            { label: "Quarantined", value: "quarantined" },
            { label: "Accepted", value: "accepted" },
          ]}
        />
        <Button
          variant="filled"
          color="gray.0"
          c="dark.9"
          leftSection={<MagnifyingGlass size={14} />}
          loading={scanning}
          onClick={onScan}
        >
          Scan Now
        </Button>
      </Group>

      <Paper p={0}>
        <Table>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>CVE / Package</Table.Th>
              <Table.Th>Exposure</Table.Th>
              <Table.Th>CVSS</Table.Th>
              <Table.Th>Patch</Table.Th>
              <Table.Th>Status</Table.Th>
              <Table.Th style={{ textAlign: "right" }}>Actions</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {vulns.length === 0 ? (
              <Table.Tr>
                <Table.Td colSpan={6}>
                  <Text size="xs" c="dimmed" ta="center" py="md">No vulnerabilities found.</Text>
                </Table.Td>
              </Table.Tr>
            ) : (
              vulns.map((v) => (
                <Table.Tr key={v.id}>
                  <Table.Td>
                    <Group gap={6}>
                      <Text size="xs" fw={600} className="mono">{v.cve}</Text>
                      {v.kev && <Badge variant="light" color="red">KEV</Badge>}
                    </Group>
                    <Text size="xs" c="dimmed" className="mono">
                      {v.pkg} {v.version} · {v.ecosystem} · {v.service || "system"}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {v.exposed ? (
                      <Badge variant="light" color="yellow">EXPOSED</Badge>
                    ) : (
                      <Text size="xs" c="dimmed" className="mono">local</Text>
                    )}
                  </Table.Td>
                  <Table.Td className="mono num" fw={600}>
                    {(Number(v.cvss) || 0).toFixed(1)}
                  </Table.Td>
                  <Table.Td className="mono">
                    {v.patch_available ? (
                      <Badge variant="light" color="green">{v.patch_version || "available"}</Badge>
                    ) : (
                      <Badge variant="light" color="red">no patch</Badge>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="dot" color={sevColor(v.status)}>
                      {v.status}
                    </Badge>
                  </Table.Td>
                  <Table.Td style={{ textAlign: "right" }}>
                    <Group gap={6} justify="flex-end" wrap="nowrap">
                      {v.status === "open" && (
                        <>
                          <Button
                            variant="outline"
                            color="red"
                            leftSection={<Prohibit size={13} />}
                            onClick={() => onAction(v.id, "quarantine")}
                          >
                            Quarantine
                          </Button>
                          <Button
                            variant="default"
                            leftSection={<Check size={13} />}
                            onClick={() => onAction(v.id, "accept")}
                          >
                            Accept 7d
                          </Button>
                        </>
                      )}
                      {v.status === "quarantined" && (
                        <Button
                          variant="default"
                          leftSection={<ArrowCounterClockwise size={13} />}
                          onClick={() => onAction(v.id, "restore")}
                        >
                          Restore
                        </Button>
                      )}
                    </Group>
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
