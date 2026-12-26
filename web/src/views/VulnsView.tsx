import { Fragment, useEffect, useMemo, useState } from "react";
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Group,
  Menu,
  Modal,
  Paper,
  SegmentedControl,
  Skeleton,
  Stack,
  Table,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import {
  ArrowCounterClockwise,
  ArrowSquareOut,
  CaretDown,
  CaretLeft,
  CaretRight,
  Check,
  CheckCircle,
  DotsThree,
  MagnifyingGlass,
  Prohibit,
  WarningCircle,
} from "@phosphor-icons/react";
import { canQuarantineVuln, handleKeyboardActivate, sevColor } from "../api";

export interface VulnFinding {
  id: string;
  node_id?: string;
  cve: string;
  kev?: boolean;
  cvss?: number;
  pkg: string;
  version?: string;
  ecosystem?: string;
  service?: string;
  exposed?: boolean;
  patch_available?: boolean;
  patch_version?: string;
  summary?: string;
  status: string;
  detected_at?: string;
  updated_at?: string;
}

interface PackageGroup {
  key: string;
  nodeId: string;
  pkg: string;
  version: string;
  ecosystem: string;
  service: string;
  items: VulnFinding[];
  openItems: VulnFinding[];
  quarantinedItems: VulnFinding[];
  hasKev: boolean;
  exposed: boolean;
  maxCvss: number;
  patchAvailable: boolean;
  patchVersion: string;
  statuses: Set<string>;
}

interface VulnsViewProps {
  vulns: VulnFinding[];
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onScan: () => void;
  scanning: boolean;
  onAction: (id: string, act: "quarantine" | "restore" | "accept") => void | Promise<void>;
  onBulkAction?: (ids: string[], act: "quarantine" | "restore" | "accept") => void | Promise<void>;
}

type SmartFilter = "actionable" | "patchable" | "open" | "handled";
type ViewMode = "packages" | "cves";

const PAGE_SIZE = 25;

export function isActionableVuln(v: VulnFinding): boolean {
  return v.status === "open" && (Boolean(v.kev) || Boolean(v.exposed) || (Number(v.cvss) || 0) >= 7);
}

function cveUrl(cve: string): string {
  const id = (cve || "").trim();
  if (id.toUpperCase().startsWith("CVE-")) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}

function formatCvss(score?: number): string {
  const n = Number(score) || 0;
  return n > 0 ? n.toFixed(1) : "—";
}

function cvssColor(score?: number): string | undefined {
  const n = Number(score) || 0;
  if (n >= 9) return "var(--vigil-crit)";
  if (n >= 7) return "var(--vigil-warn)";
  if (n > 0) return "var(--vigil-text)";
  return "var(--vigil-subtle)";
}

function clipVersion(v: string, max = 26): string {
  if (!v) return "";
  return v.length > max ? `${v.slice(0, max - 1)}…` : v;
}

function buildPackageGroups(items: VulnFinding[]): PackageGroup[] {
  const map = new Map<string, PackageGroup>();

  for (const v of items) {
    const nodeId = v.node_id || "";
    const pkg = v.pkg || "unknown";
    const version = v.version || "";
    const ecosystem = v.ecosystem || "";
    const service = v.service || "";
    const key = `${nodeId}||${pkg}||${version}||${ecosystem}||${service}`;

    let grp = map.get(key);
    if (!grp) {
      grp = {
        key,
        nodeId,
        pkg,
        version,
        ecosystem,
        service,
        items: [],
        openItems: [],
        quarantinedItems: [],
        hasKev: false,
        exposed: false,
        maxCvss: 0,
        patchAvailable: false,
        patchVersion: "",
        statuses: new Set<string>(),
      };
      map.set(key, grp);
    }

    grp.items.push(v);
    grp.statuses.add(v.status || "open");
    if (v.status === "open") grp.openItems.push(v);
    if (v.status === "quarantined") grp.quarantinedItems.push(v);
    if (v.kev) grp.hasKev = true;
    if (v.exposed) grp.exposed = true;
    const score = Number(v.cvss) || 0;
    if (score > grp.maxCvss) grp.maxCvss = score;
    if (v.patch_available) {
      grp.patchAvailable = true;
      if (v.patch_version && (!grp.patchVersion || v.patch_version.length < grp.patchVersion.length)) {
        grp.patchVersion = v.patch_version;
      }
    }
  }

  const groups = Array.from(map.values());
  for (const g of groups) {
    g.items.sort((a, b) => {
      if (Boolean(a.kev) !== Boolean(b.kev)) return a.kev ? -1 : 1;
      if (Boolean(a.exposed) !== Boolean(b.exposed)) return a.exposed ? -1 : 1;
      const diff = (Number(b.cvss) || 0) - (Number(a.cvss) || 0);
      if (diff !== 0) return diff;
      return String(a.cve || "").localeCompare(String(b.cve || ""));
    });
  }

  groups.sort((a, b) => {
    if (a.hasKev !== b.hasKev) return a.hasKev ? -1 : 1;
    if (a.exposed !== b.exposed) return a.exposed ? -1 : 1;
    if (a.maxCvss !== b.maxCvss) return b.maxCvss - a.maxCvss;
    if (a.patchAvailable !== b.patchAvailable) return a.patchAvailable ? -1 : 1;
    if (a.items.length !== b.items.length) return b.items.length - a.items.length;
    return a.pkg.localeCompare(b.pkg);
  });

  return groups;
}

export function VulnsView({
  vulns,
  loading = false,
  error = null,
  onRetry,
  onScan,
  scanning,
  onAction,
  onBulkAction,
}: VulnsViewProps) {
  const [viewMode, setViewMode] = useState<ViewMode>("packages");
  const [manualFilter, setManualFilter] = useState<SmartFilter | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [quarantineConfirm, setQuarantineConfirm] = useState<{
    title: string;
    service?: string;
    count: number;
    onConfirm: () => Promise<void>;
  } | null>(null);

  const buckets = useMemo(() => {
    const actionable: VulnFinding[] = [];
    const patchable: VulnFinding[] = [];
    const open: VulnFinding[] = [];
    const handled: VulnFinding[] = [];

    for (const v of vulns) {
      if (v.status === "open") {
        open.push(v);
        if (isActionableVuln(v)) actionable.push(v);
        if (v.patch_available) patchable.push(v);
      } else {
        handled.push(v);
      }
    }

    return { actionable, patchable, open, handled };
  }, [vulns]);

  const smartDefault = useMemo<{ filter: SmartFilter; notice: string | null }>(() => {
    if (buckets.actionable.length > 0) {
      return { filter: "actionable", notice: null };
    }
    if (buckets.patchable.length > 0) {
      const pkgCount = buildPackageGroups(buckets.patchable).length;
      return {
        filter: "patchable",
        notice: `0 critical or exposed CVEs — showing ${pkgCount} patchable ${pkgCount === 1 ? "package" : "packages"} (${buckets.patchable.length} CVEs).`,
      };
    }
    if (buckets.open.length > 0) {
      const pkgCount = buildPackageGroups(buckets.open).length;
      return {
        filter: "open",
        notice: `0 critical, exposed, or patchable CVEs — showing ${pkgCount} local open ${pkgCount === 1 ? "package" : "packages"} (${buckets.open.length} CVEs).`,
      };
    }
    return { filter: "open", notice: null };
  }, [buckets]);

  const activeFilter: SmartFilter = manualFilter ?? smartDefault.filter;
  const fallbackNotice = manualFilter === null ? smartDefault.notice : null;
  const showStatusCol = activeFilter === "handled";

  const hasMultipleNodes = useMemo(() => {
    const ids = new Set<string>();
    for (const v of vulns) {
      if (v.node_id) ids.add(v.node_id);
      if (ids.size > 1) return true;
    }
    return false;
  }, [vulns]);

  const filteredVulns = useMemo(() => {
    const base = buckets[activeFilter];
    const q = search.trim().toLowerCase();
    if (!q) return base;
    return base.filter((v) => {
      return (
        String(v.pkg || "").toLowerCase().includes(q) ||
        String(v.cve || "").toLowerCase().includes(q) ||
        String(v.summary || "").toLowerCase().includes(q) ||
        String(v.version || "").toLowerCase().includes(q) ||
        String(v.service || "").toLowerCase().includes(q) ||
        String(v.ecosystem || "").toLowerCase().includes(q) ||
        String(v.node_id || "").toLowerCase().includes(q)
      );
    });
  }, [buckets, activeFilter, search]);

  const packageGroups = useMemo(() => buildPackageGroups(filteredVulns), [filteredVulns]);

  const totalItems = viewMode === "packages" ? packageGroups.length : filteredVulns.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);

  useEffect(() => {
    setPage(1);
  }, [activeFilter, viewMode, search]);

  const pagedPackages = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return packageGroups.slice(start, start + PAGE_SIZE);
  }, [packageGroups, safePage]);

  const pagedCves = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredVulns.slice(start, start + PAGE_SIZE);
  }, [filteredVulns, safePage]);

  const runSingleAction = async (id: string, act: "quarantine" | "restore" | "accept") => {
    setBusyKey(id);
    try {
      await onAction(id, act);
    } finally {
      setBusyKey(null);
    }
  };

  const runPackageAction = async (grp: PackageGroup, act: "quarantine" | "restore" | "accept") => {
    const targets = act === "restore" ? grp.quarantinedItems : grp.openItems;
    const ids = targets.map((v) => v.id);
    if (ids.length === 0) return;
    setBusyKey(grp.key);
    try {
      if (onBulkAction) {
        await onBulkAction(ids, act);
      } else {
        for (const id of ids) {
          await onAction(id, act);
        }
      }
    } finally {
      setBusyKey(null);
    }
  };

  const requestSingleQuarantine = (v: VulnFinding) => {
    const svc = String(v.service || "").trim();
    if (!svc) return;
    setQuarantineConfirm({
      title: `Quarantine ${v.cve} (${v.pkg})`,
      service: svc,
      count: 1,
      onConfirm: () => runSingleAction(v.id, "quarantine"),
    });
  };

  const requestPackageQuarantine = (grp: PackageGroup) => {
    const targets = grp.openItems.filter(canQuarantineVuln);
    const svc = String(grp.service || targets[0]?.service || "").trim();
    if (targets.length === 0 || !svc) return;
    setQuarantineConfirm({
      title:
        targets.length > 1
          ? `Quarantine ${grp.pkg} (${targets.length} CVEs)`
          : `Quarantine ${grp.pkg}`,
      service: svc,
      count: targets.length,
      onConfirm: () => runPackageAction({ ...grp, openItems: targets }, "quarantine"),
    });
  };

  const toggleExpand = (key: string) => {
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const filterData = [
    {
      label: buckets.actionable.length > 0 ? `Actionable (${buckets.actionable.length})` : "Actionable",
      value: "actionable",
    },
    {
      label: buckets.patchable.length > 0 ? `Patchable (${buckets.patchable.length})` : "Patchable",
      value: "patchable",
    },
    {
      label: buckets.open.length > 0 ? `All Open (${buckets.open.length})` : "All Open",
      value: "open",
    },
    {
      label: buckets.handled.length > 0 ? `Handled (${buckets.handled.length})` : "Handled",
      value: "handled",
    },
  ];

  const startIdx = totalItems === 0 ? 0 : (safePage - 1) * PAGE_SIZE + 1;
  const endIdx = Math.min(safePage * PAGE_SIZE, totalItems);
  const unitLabel = viewMode === "packages" ? (totalItems === 1 ? "package" : "packages") : (totalItems === 1 ? "CVE" : "CVEs");

  return (
    <Stack gap="md">
      {/* Controls bar */}
      <Group justify="space-between" wrap="wrap" gap="sm">
        <Group gap="sm" wrap="wrap">
          <SegmentedControl
            value={activeFilter}
            onChange={(val) => setManualFilter(val as SmartFilter)}
            data={filterData}
          />
          <SegmentedControl
            value={viewMode}
            onChange={(val) => setViewMode(val as ViewMode)}
            data={[
              { label: "By Package", value: "packages" },
              { label: "All CVEs", value: "cves" },
            ]}
          />
        </Group>

        <Group gap="xs" wrap="nowrap">
          <TextInput
            aria-label="Search vulnerabilities"
            placeholder="Search package, CVE, service…"
            leftSection={<MagnifyingGlass size={14} />}
            value={search}
            onChange={(e) => setSearch(e.currentTarget.value)}
            w={240}
          />
          <Button
            variant="default"
            leftSection={<MagnifyingGlass size={14} />}
            loading={scanning}
            onClick={onScan}
          >
            Scan
          </Button>
        </Group>
      </Group>

      {/* Error banner */}
      {error && !loading && (
        <Alert
          variant="light"
          color="red"
          icon={<WarningCircle size={16} />}
          role="alert"
        >
          <Group justify="space-between" align="center" wrap="wrap" gap="xs">
            <Text size="xs">{error}</Text>
            <Button size="xs" variant="default" onClick={onRetry || onScan}>
              Retry
            </Button>
          </Group>
        </Alert>
      )}

      {/* Calm fallback notice when 0 actionable CVEs */}
      {!loading && !error && fallbackNotice && (
        <Paper px="md" py="xs" style={{ background: "var(--vigil-surface-2)" }}>
          <Group gap="xs" wrap="nowrap">
            <CheckCircle size={15} color="var(--vigil-ok)" style={{ flexShrink: 0 }} />
            <Text size="xs" c="dimmed">
              {fallbackNotice}
            </Text>
          </Group>
        </Paper>
      )}

      {/* Main table */}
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
                        onClick={() => toggleExpand(grp.key)}
                        onKeyDown={(e) => handleKeyboardActivate(e, () => toggleExpand(grp.key), { selfOnly: true })}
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
                              <Menu.Item onClick={() => toggleExpand(grp.key)}>
                                {isOpen ? "Collapse CVEs" : `Show ${grp.items.length} CVEs`}
                              </Menu.Item>
                              {grp.openItems.length > 0 && (
                                <>
                                  <Menu.Divider />
                                  <Menu.Item
                                    leftSection={<Check size={14} />}
                                    onClick={() => runPackageAction(grp, "accept")}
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
                                    onClick={() => requestPackageQuarantine(grp)}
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
                                    onClick={() => runPackageAction(grp, "restore")}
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
                                            <Menu.Item
                                              leftSection={<Check size={13} />}
                                              onClick={() => runSingleAction(v.id, "accept")}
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
                                              onClick={() => requestSingleQuarantine(v)}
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
                                            onClick={() => runSingleAction(v.id, "restore")}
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
                              <Menu.Item
                                leftSection={<Check size={14} />}
                                onClick={() => runSingleAction(v.id, "accept")}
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
                                onClick={() => requestSingleQuarantine(v)}
                              >
                                {canQuarantineVuln(v) ? "Quarantine" : "Quarantine (no service)"}
                              </Menu.Item>
                            </>
                          )}
                          {v.status === "quarantined" && (
                            <Menu.Item
                              leftSection={<ArrowCounterClockwise size={14} />}
                              onClick={() => runSingleAction(v.id, "restore")}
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
              {viewMode === "packages" && filteredVulns.length !== totalItems
                ? ` (${filteredVulns.length.toLocaleString()} CVEs)`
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

      <Modal
        opened={Boolean(quarantineConfirm)}
        onClose={() => setQuarantineConfirm(null)}
        title={quarantineConfirm?.title || "Confirm Quarantine"}
      >
        <Stack gap="md">
          {quarantineConfirm?.service && quarantineConfirm.service !== "system" ? (
            <Text size="sm" c="dimmed">
              Quarantining will stop and disable the associated systemd service (
              <Text span className="mono">
                systemctl disable --now {quarantineConfirm.service}
              </Text>
              ) and mark {quarantineConfirm?.count || 0} CVE finding(s) as quarantined.
            </Text>
          ) : (
            <Text size="sm" c="dimmed">
              This finding is scoped to <Text span className="mono">system</Text>. Vigil will mark{" "}
              {quarantineConfirm?.count || 0} CVE finding(s) as quarantined without stopping a
              dedicated unit.
            </Text>
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" onClick={() => setQuarantineConfirm(null)}>
              Cancel
            </Button>
            <Button
              variant="filled"
              color="red"
              onClick={async () => {
                const fn = quarantineConfirm?.onConfirm;
                setQuarantineConfirm(null);
                if (fn) {
                  await fn();
                }
              }}
            >
              Quarantine
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
