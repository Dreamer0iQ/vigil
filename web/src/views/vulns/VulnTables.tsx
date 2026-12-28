import { Fragment } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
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
  ArrowCounterClockwise,
  ArrowSquareOut,
  CaretDown,
  CaretLeft,
  CaretRight,
  Check,
  DotsThree,
  Prohibit,
  Wrench,
} from "@phosphor-icons/react";
import { canPatchVuln, canQuarantineVuln, handleKeyboardActivate, sevColor } from "../../api";
import {
  clipVersion,
  cveUrl,
  cvssColor,
  formatCvss,
  PackageGroup,
  SmartFilter,
  ViewMode,
  VulnFinding,
} from "./vulnHelpers";

interface VulnTablesProps {
  viewMode: ViewMode;
  activeFilter: SmartFilter;
  search: string;
  loading: boolean;
  error: string | null;
  showStatusCol: boolean;
  hasMultipleNodes: boolean;
  pagedPackages: PackageGroup[];
  pagedCves: VulnFinding[];
  expanded: Record<string, boolean>;
  busyKey: string | null;
  totalItems: number;
  filteredCount: number;
  safePage: number;
  totalPages: number;
  startIdx: number;
  endIdx: number;
  unitLabel: string;
  onToggleExpand: (key: string) => void;
  onRunSingleAction: (id: string, act: "quarantine" | "restore" | "accept") => Promise<void>;
  onRunPackageAction: (grp: PackageGroup, act: "quarantine" | "restore" | "accept") => Promise<void>;
  onRequestSingleQuarantine: (v: VulnFinding) => void;
  onRequestPackageQuarantine: (grp: PackageGroup) => void;
  onRequestSinglePatch?: (v: VulnFinding) => void;
  onRequestPackagePatch?: (grp: PackageGroup) => void;
  onPageChange: (updater: (p: number) => number) => void;
}

export function VulnTables({
  viewMode,
  activeFilter,
  search,
  loading,
  error,
  showStatusCol,
  hasMultipleNodes,
  pagedPackages,
  pagedCves,
  expanded,
  busyKey,
  totalItems,
  filteredCount,
  safePage,
  totalPages,
  startIdx,
  endIdx,
  unitLabel,
  onToggleExpand,
  onRunSingleAction,
  onRunPackageAction,
  onRequestSingleQuarantine,
  onRequestPackageQuarantine,
  onRequestSinglePatch,
  onRequestPackagePatch,
  onPageChange,
}: VulnTablesProps) {
  return (
    <Paper p={0} style={{ overflow: "hidden" }}>
      <Table.ScrollContainer minWidth={640}>
        {viewMode === "packages" ? (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Package</Table.Th>
                <Table.Th w={96}>CVEs</Table.Th>
                <Table.Th w={92}>Max CVSS</Table.Th>
                <Table.Th w={104}>Exposure</Table.Th>
                <Table.Th w={210}>Patch</Table.Th>
                {showStatusCol && <Table.Th w={110}>Status</Table.Th>}
                <Table.Th w={48} style={{ textAlign: "right" }} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {loading ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <Table.Tr key={`vuln-pkg-skel-${idx}`}>
                    <Table.Td>
                      <Stack gap={6}>
                        <Skeleton height={12} width="55%" radius="xs" />
                        <Skeleton height={10} width="40%" radius="xs" />
                      </Stack>
                    </Table.Td>
                    <Table.Td><Skeleton height={12} width={48} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={38} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={54} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width="72%" radius="xs" /></Table.Td>
                    {showStatusCol && <Table.Td><Skeleton height={12} width={56} radius="xs" /></Table.Td>}
                    <Table.Td><Skeleton height={18} width={18} radius="xs" ml="auto" /></Table.Td>
                  </Table.Tr>
                ))
              ) : pagedPackages.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={showStatusCol ? 7 : 6}>
                    <Text size="xs" c="dimmed" ta="center" py="xl">
                      {error
                        ? "Unable to load vulnerabilities."
                        : search.trim()
                        ? "No matching packages."
                        : activeFilter === "actionable"
                        ? "No critical or internet-exposed vulnerabilities."
                        : "No vulnerabilities in this view."}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                pagedPackages.map((grp) => {
                  const isOpen = Boolean(expanded[grp.key]);
                  const isBusy = busyKey === grp.key;
                  const metaParts = [
                    hasMultipleNodes && grp.nodeId ? grp.nodeId : "",
                    grp.version,
                    grp.ecosystem,
                    grp.service && grp.service !== "system" ? grp.service : "",
                  ].filter(Boolean);
                  const singleStatus = grp.statuses.size === 1 ? Array.from(grp.statuses)[0] : "mixed";
                  const grpQuarantinable = grp.openItems.filter(canQuarantineVuln);
                  const grpCanQuarantine = grpQuarantinable.length > 0;

                  return (
                    <Fragment key={grp.key}>
                      <Table.Tr
                        role="button"
                        tabIndex={0}
                        aria-expanded={isOpen}
                        style={{ cursor: "pointer" }}
                        onClick={() => onToggleExpand(grp.key)}
                        onKeyDown={(e) => handleKeyboardActivate(e, () => onToggleExpand(grp.key), { selfOnly: true })}
                      >
                        <Table.Td>
                          <Group gap={8} wrap="nowrap">
                            <span style={{ color: "var(--vigil-subtle)", display: "inline-flex", flexShrink: 0 }}>
                              {isOpen ? <CaretDown size={13} /> : <CaretRight size={13} />}
                            </span>
                            <div style={{ minWidth: 0 }}>
                              <Group gap={6} wrap="nowrap">
                                <Text size="sm" fw={500} truncate>
                                  {grp.pkg}
                                </Text>
                                {hasMultipleNodes && grp.nodeId && (
                                  <span className="vigil-count-chip mono">{grp.nodeId}</span>
                                )}
                                {grp.hasKev && (
                                  <Tooltip label="Known Exploited Vulnerability (CISA KEV catalog)" withArrow>
                                    <Badge variant="light" color="red" size="xs" style={{ cursor: "help" }}>
                                      KEV
                                    </Badge>
                                  </Tooltip>
                                )}
                              </Group>
                              {metaParts.length > 0 && (
                                <Text size="xs" c="dimmed" className="mono" truncate title={metaParts.join(" · ")}>
                                  {clipVersion(grp.version, 34)}
                                  {grp.ecosystem ? ` · ${grp.ecosystem}` : ""}
                                  {grp.service && grp.service !== "system" ? ` · ${grp.service}` : ""}
                                </Text>
                              )}
                            </div>
                          </Group>
                        </Table.Td>

                        <Table.Td>
                          <Text size="xs" c="dimmed" className="num">
                            {grp.items.length} {grp.items.length === 1 ? "CVE" : "CVEs"}
                          </Text>
                        </Table.Td>

                        <Table.Td>
                          <Text
                            size="xs"
                            fw={grp.maxCvss >= 7 ? 600 : 400}
                            className="mono num"
                            style={{ color: cvssColor(grp.maxCvss) }}
                          >
                            {formatCvss(grp.maxCvss)}
                          </Text>
                        </Table.Td>

                        <Table.Td>
                          {grp.exposed ? (
                            <Group gap={6} wrap="nowrap">
                              <span
                                className="vigil-inline-dot"
                                style={{ background: grp.hasKev || grp.maxCvss >= 7 ? "var(--vigil-crit)" : "var(--vigil-warn)" }}
                              />
                              <Text
                                size="xs"
                                fw={500}
                                style={{ color: grp.hasKev || grp.maxCvss >= 7 ? "var(--vigil-crit)" : "var(--vigil-warn)" }}
                              >
                                Public
                              </Text>
                            </Group>
                          ) : (
                            <Text size="xs" c="dimmed">
                              Local
                            </Text>
                          )}
                        </Table.Td>

                        <Table.Td>
                          {grp.patchAvailable ? (
                            <Group gap={6} wrap="nowrap" title={grp.patchVersion || "Patch available"}>
                              <span className="vigil-inline-dot" style={{ background: "var(--vigil-ok)" }} />
                              <Text size="xs" className="mono" truncate style={{ maxWidth: 175 }}>
                                {clipVersion(grp.patchVersion || "Available", 24)}
                              </Text>
                            </Group>
                          ) : (
                            <Text size="xs" c="dimmed">
                              No patch
                            </Text>
                          )}
                        </Table.Td>

                        {showStatusCol && (
                          <Table.Td>
                            <Badge variant="light" color={sevColor(singleStatus)}>
                              {singleStatus}
                            </Badge>
                          </Table.Td>
                        )}

                        <Table.Td
                          style={{ textAlign: "right" }}
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Menu position="bottom-end" width={190}>
                            <Menu.Target>
                              <ActionIcon
                                variant="subtle"
                                color="gray"
                                size="sm"
                                loading={isBusy}
                                aria-label={`Actions for ${grp.pkg}`}
                              >
                                <DotsThree size={16} weight="bold" />
                              </ActionIcon>
                            </Menu.Target>
                            <Menu.Dropdown>
                              <Menu.Item onClick={() => onToggleExpand(grp.key)}>
                                {isOpen ? "Collapse CVEs" : `Show ${grp.items.length} CVEs`}
                              </Menu.Item>
                              {grp.openItems.length > 0 && (
                                <>
                                  <Menu.Divider />
                                  {onRequestPackagePatch && (
                                    <Menu.Item
                                      leftSection={<Wrench size={14} />}
                                      onClick={() => onRequestPackagePatch(grp)}
                                    >
                                      {grp.patchAvailable ? "Fix / Patch (check)" : "Check patch safety"}
                                    </Menu.Item>
                                  )}
                                  <Menu.Item
                                    leftSection={<Check size={14} />}
                                    onClick={() => onRunPackageAction(grp, "accept")}
                                  >
                                    {grp.openItems.length > 1
                                      ? `Accept all ${grp.openItems.length} (7d)`
                                      : "Accept risk (7d)"}
                                  </Menu.Item>
                                  <Menu.Item
                                    color="red"
                                    leftSection={<Prohibit size={14} />}
                                    disabled={!grpCanQuarantine}
                                    title={
                                      !grpCanQuarantine
                                        ? "No systemd service linked — patch or Accept 7d"
                                        : undefined
                                    }
                                    onClick={() => onRequestPackageQuarantine(grp)}
                                  >
                                    {!grpCanQuarantine
                                      ? "Quarantine (no service)"
                                      : grpQuarantinable.length > 1
                                      ? `Quarantine all (${grpQuarantinable.length})`
                                      : "Quarantine"}
                                  </Menu.Item>
                                </>
                              )}
                              {grp.quarantinedItems.length > 0 && (
                                <>
                                  <Menu.Divider />
                                  <Menu.Item
                                    leftSection={<ArrowCounterClockwise size={14} />}
                                    onClick={() => onRunPackageAction(grp, "restore")}
                                  >
                                    Restore package
                                  </Menu.Item>
                                </>
                              )}
                            </Menu.Dropdown>
                          </Menu>
                        </Table.Td>
                      </Table.Tr>

                      {isOpen && (
                        <Table.Tr className="vigil-expanded-row">
                          <Table.Td colSpan={showStatusCol ? 7 : 6} p={0}>
                            <div>
                              {grp.items.map((v) => (
                                <div key={v.id} className="vigil-cve-subrow">
                                  <Group gap={6} wrap="nowrap">
                                    <Anchor
                                      href={cveUrl(v.cve)}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      size="xs"
                                      className="mono"
                                      fw={500}
                                      c="inherit"
                                      underline="hover"
                                      style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                                    >
                                      {v.cve}
                                      <ArrowSquareOut size={11} style={{ opacity: 0.55 }} />
                                    </Anchor>
                                    {v.kev && (
                                      <Tooltip label="Known Exploited Vulnerability (CISA KEV catalog)" withArrow>
                                        <Badge variant="light" color="red" size="xs" style={{ cursor: "help" }}>
                                          KEV
                                        </Badge>
                                      </Tooltip>
                                    )}
                                    {v.status !== "open" && (
                                      <Badge variant="light" color={sevColor(v.status)} size="xs">
                                        {v.status}
                                      </Badge>
                                    )}
                                  </Group>

                                  <Text size="xs" c="dimmed" lineClamp={1} title={v.summary || ""}>
                                    {v.summary || "No advisory summary provided."}
                                  </Text>

                                  <Text
                                    size="xs"
                                    className="mono num"
                                    style={{ color: cvssColor(v.cvss), textAlign: "right" }}
                                  >
                                    {formatCvss(v.cvss)}
                                  </Text>

                                  <div style={{ minWidth: 0 }}>
                                    {v.patch_available ? (
                                      <Group gap={5} wrap="nowrap" title={v.patch_version || "Patch available"}>
                                        <span className="vigil-inline-dot" style={{ background: "var(--vigil-ok)" }} />
                                        <Text size="xs" className="mono" c="dimmed" truncate style={{ maxWidth: 140 }}>
                                          {clipVersion(v.patch_version || "Fix available", 20)}
                                        </Text>
                                      </Group>
                                    ) : (
                                      <Text size="xs" c="dimmed">
                                        No patch
                                      </Text>
                                    )}
                                  </div>

                                  <div style={{ textAlign: "right" }}>
                                    <Menu position="bottom-end" width={160}>
                                      <Menu.Target>
                                        <ActionIcon
                                          variant="subtle"
                                          color="gray"
                                          size="xs"
                                          loading={busyKey === v.id}
                                          aria-label={`Actions for ${v.cve}`}
                                        >
                                          <DotsThree size={15} weight="bold" />
                                        </ActionIcon>
                                      </Menu.Target>
                                      <Menu.Dropdown>
                                        {v.status === "open" && (
                                          <>
                                            {onRequestSinglePatch && canPatchVuln(v) && (
                                              <Menu.Item
                                                leftSection={<Wrench size={13} />}
                                                onClick={() => onRequestSinglePatch(v)}
                                              >
                                                Fix / Patch
                                              </Menu.Item>
                                            )}
                                            <Menu.Item
                                              leftSection={<Check size={13} />}
                                              onClick={() => onRunSingleAction(v.id, "accept")}
                                            >
                                              Accept 7d
                                            </Menu.Item>
                                            <Menu.Item
                                              color="red"
                                              leftSection={<Prohibit size={13} />}
                                              disabled={!canQuarantineVuln(v)}
                                              title={
                                                !canQuarantineVuln(v)
                                                  ? "No systemd service linked — patch or Accept 7d"
                                                  : undefined
                                              }
                                              onClick={() => onRequestSingleQuarantine(v)}
                                            >
                                              {canQuarantineVuln(v)
                                                ? "Quarantine"
                                                : "Quarantine (no service)"}
                                            </Menu.Item>
                                          </>
                                        )}
                                        {v.status === "quarantined" && (
                                          <Menu.Item
                                            leftSection={<ArrowCounterClockwise size={13} />}
                                            onClick={() => onRunSingleAction(v.id, "restore")}
                                          >
                                            Restore
                                          </Menu.Item>
                                        )}
                                        <Menu.Item
                                          component="a"
                                          href={cveUrl(v.cve)}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          leftSection={<ArrowSquareOut size={13} />}
                                        >
                                          View advisory
                                        </Menu.Item>
                                      </Menu.Dropdown>
                                    </Menu>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </Table.Td>
                        </Table.Tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </Table.Tbody>
          </Table>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>CVE / Package</Table.Th>
                <Table.Th w={90}>CVSS</Table.Th>
                <Table.Th w={100}>Exposure</Table.Th>
                <Table.Th w={200}>Patch</Table.Th>
                {showStatusCol && <Table.Th w={110}>Status</Table.Th>}
                <Table.Th w={48} style={{ textAlign: "right" }} />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {loading ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <Table.Tr key={`vuln-cve-skel-${idx}`}>
                    <Table.Td>
                      <Stack gap={6}>
                        <Skeleton height={12} width="58%" radius="xs" />
                        <Skeleton height={10} width="72%" radius="xs" />
                      </Stack>
                    </Table.Td>
                    <Table.Td><Skeleton height={12} width={38} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width={54} radius="xs" /></Table.Td>
                    <Table.Td><Skeleton height={12} width="70%" radius="xs" /></Table.Td>
                    {showStatusCol && <Table.Td><Skeleton height={12} width={56} radius="xs" /></Table.Td>}
                    <Table.Td><Skeleton height={18} width={18} radius="xs" ml="auto" /></Table.Td>
                  </Table.Tr>
                ))
              ) : pagedCves.length === 0 ? (
                <Table.Tr>
                  <Table.Td colSpan={showStatusCol ? 6 : 5}>
                    <Text size="xs" c="dimmed" ta="center" py="xl">
                      {error ? "Unable to load vulnerabilities." : "No matching vulnerabilities."}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              ) : (
                pagedCves.map((v) => (
                  <Table.Tr key={v.id}>
                    <Table.Td>
                      <Group gap={6} wrap="nowrap">
                        <Anchor
                          href={cveUrl(v.cve)}
                          target="_blank"
                          rel="noopener noreferrer"
                          size="xs"
                          fw={600}
                          className="mono"
                          c="inherit"
                          underline="hover"
                        >
                          {v.cve}
                        </Anchor>
                        <Text size="xs" fw={500}>
                          {v.pkg}
                        </Text>
                        {hasMultipleNodes && v.node_id && (
                          <span className="vigil-count-chip mono">{v.node_id}</span>
                        )}
                        {v.kev && (
                          <Tooltip label="Known Exploited Vulnerability (CISA KEV catalog)" withArrow>
                            <Badge variant="light" color="red" size="xs" style={{ cursor: "help" }}>
                              KEV
                            </Badge>
                          </Tooltip>
                        )}
                      </Group>
                      <Text size="xs" c="dimmed" lineClamp={1} title={v.summary || ""}>
                        <span className="mono">{clipVersion(v.version || "", 26)}</span>
                        {v.ecosystem ? ` · ${v.ecosystem}` : ""}
                        {v.summary ? ` — ${v.summary}` : ""}
                      </Text>
                    </Table.Td>

                    <Table.Td>
                      <Text
                        size="xs"
                        fw={(Number(v.cvss) || 0) >= 7 ? 600 : 400}
                        className="mono num"
                        style={{ color: cvssColor(v.cvss) }}
                      >
                        {formatCvss(v.cvss)}
                      </Text>
                    </Table.Td>

                    <Table.Td>
                      {v.exposed ? (
                        <Group gap={6} wrap="nowrap">
                          <span
                            className="vigil-inline-dot"
                            style={{ background: v.kev || (Number(v.cvss) || 0) >= 7 ? "var(--vigil-crit)" : "var(--vigil-warn)" }}
                          />
                          <Text
                            size="xs"
                            fw={500}
                            style={{ color: v.kev || (Number(v.cvss) || 0) >= 7 ? "var(--vigil-crit)" : "var(--vigil-warn)" }}
                          >
                            Public
                          </Text>
                        </Group>
                      ) : (
                        <Text size="xs" c="dimmed">
                          Local
                        </Text>
                      )}
                    </Table.Td>

                    <Table.Td>
                      {v.patch_available ? (
                        <Group gap={6} wrap="nowrap" title={v.patch_version || "Patch available"}>
                          <span className="vigil-inline-dot" style={{ background: "var(--vigil-ok)" }} />
                          <Text size="xs" className="mono" truncate style={{ maxWidth: 165 }}>
                            {clipVersion(v.patch_version || "Available", 24)}
                          </Text>
                        </Group>
                      ) : (
                        <Text size="xs" c="dimmed">
                          No patch
                        </Text>
                      )}
                    </Table.Td>

                    {showStatusCol && (
                      <Table.Td>
                        <Badge variant="light" color={sevColor(v.status)}>
                          {v.status}
                        </Badge>
                      </Table.Td>
                    )}

                    <Table.Td style={{ textAlign: "right" }}>
                      <Menu position="bottom-end" width={160}>
                        <Menu.Target>
                          <ActionIcon
                            variant="subtle"
                            color="gray"
                            size="sm"
                            loading={busyKey === v.id}
                            aria-label={`Actions for ${v.cve}`}
                          >
                            <DotsThree size={16} weight="bold" />
                          </ActionIcon>
                        </Menu.Target>
                        <Menu.Dropdown>
                          {v.status === "open" && (
                            <>
                              {onRequestSinglePatch && canPatchVuln(v) && (
                                <Menu.Item
                                  leftSection={<Wrench size={14} />}
                                  onClick={() => onRequestSinglePatch(v)}
                                >
                                  Fix / Patch
                                </Menu.Item>
                              )}
                              <Menu.Item
                                leftSection={<Check size={14} />}
                                onClick={() => onRunSingleAction(v.id, "accept")}
                              >
                                Accept 7d
                              </Menu.Item>
                              <Menu.Item
                                color="red"
                                leftSection={<Prohibit size={14} />}
                                disabled={!canQuarantineVuln(v)}
                                title={
                                  !canQuarantineVuln(v)
                                    ? "No systemd service linked — patch or Accept 7d"
                                    : undefined
                                }
                                onClick={() => onRequestSingleQuarantine(v)}
                              >
                                {canQuarantineVuln(v) ? "Quarantine" : "Quarantine (no service)"}
                              </Menu.Item>
                            </>
                          )}
                          {v.status === "quarantined" && (
                            <Menu.Item
                              leftSection={<ArrowCounterClockwise size={14} />}
                              onClick={() => onRunSingleAction(v.id, "restore")}
                            >
                              Restore
                            </Menu.Item>
                          )}
                          <Menu.Item
                            component="a"
                            href={cveUrl(v.cve)}
                            target="_blank"
                            rel="noopener noreferrer"
                            leftSection={<ArrowSquareOut size={14} />}
                          >
                            View advisory
                          </Menu.Item>
                        </Menu.Dropdown>
                      </Menu>
                    </Table.Td>
                  </Table.Tr>
                ))
              )}
            </Table.Tbody>
          </Table>
        )}
      </Table.ScrollContainer>

      {/* Clean pagination footer */}
      {totalItems > 0 && (
        <Group
          justify="space-between"
          px="md"
          py="xs"
          style={{ borderTop: "1px solid var(--vigil-border)" }}
        >
          <Text size="xs" c="dimmed" className="num">
            Showing {startIdx}–{endIdx} of {totalItems.toLocaleString()} {unitLabel}
            {viewMode === "packages" && filteredCount !== totalItems
              ? ` (${filteredCount.toLocaleString()} CVEs)`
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
                onClick={() => onPageChange((p) => Math.max(1, p - 1))}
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
                onClick={() => onPageChange((p) => Math.min(totalPages, p + 1))}
              >
                Next
              </Button>
            </Group>
          )}
        </Group>
      )}
    </Paper>
  );
}
