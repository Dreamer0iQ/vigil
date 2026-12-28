import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Button,
  Group,
  Paper,
  SegmentedControl,
  Stack,
  Text,
  TextInput,
} from "@mantine/core";
import { CheckCircle, MagnifyingGlass, WarningCircle } from "@phosphor-icons/react";
import type { VulnPatchPlan, VulnPatchResult } from "../api";
import {
  buildPackageGroups,
  isActionableVuln,
  PAGE_SIZE,
  PackageGroup,
  SmartFilter,
  ViewMode,
  VulnFinding,
} from "./vulns/vulnHelpers";
import { VulnPatchModal } from "./vulns/VulnPatchModal";
import {
  buildPackageQuarantineConfirm,
  buildSingleQuarantineConfirm,
  QuarantineConfirmState,
  VulnQuarantineModal,
} from "./vulns/VulnQuarantineModal";
import { VulnTables } from "./vulns/VulnTables";

export { isActionableVuln };
export type { VulnFinding };

interface VulnsViewProps {
  vulns: VulnFinding[];
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onScan: () => void;
  scanning: boolean;
  onAction: (id: string, act: "quarantine" | "restore" | "accept") => void | Promise<void>;
  onBulkAction?: (ids: string[], act: "quarantine" | "restore" | "accept") => void | Promise<void>;
  onPlanPatch?: (id: string) => Promise<VulnPatchPlan>;
  onApplyPatch?: (id: string) => Promise<VulnPatchResult>;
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
  onPlanPatch,
  onApplyPatch,
}: VulnsViewProps) {
  const [viewMode, setViewMode] = useState<ViewMode>("packages");
  const [manualFilter, setManualFilter] = useState<SmartFilter | null>(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [quarantineConfirm, setQuarantineConfirm] = useState<QuarantineConfirmState | null>(null);
  const [patchTarget, setPatchTarget] = useState<VulnFinding | null>(null);
  const [patchPlan, setPatchPlan] = useState<VulnPatchPlan | null>(null);
  const [patchPlanLoading, setPatchPlanLoading] = useState(false);
  const [patchPlanError, setPatchPlanError] = useState<string | null>(null);
  const [patchApplyError, setPatchApplyError] = useState<string | null>(null);
  const [patchApplying, setPatchApplying] = useState(false);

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
    const next = buildSingleQuarantineConfirm(v, () => runSingleAction(v.id, "quarantine"));
    if (next) setQuarantineConfirm(next);
  };

  const requestPackageQuarantine = (grp: PackageGroup) => {
    const next = buildPackageQuarantineConfirm(grp, (targets) =>
      runPackageAction({ ...grp, openItems: targets }, "quarantine")
    );
    if (next) setQuarantineConfirm(next);
  };

  const openPatchPreFlight = async (v: VulnFinding) => {
    if (!onPlanPatch) return;
    setPatchTarget(v);
    setPatchPlan(null);
    setPatchPlanError(null);
    setPatchApplyError(null);
    setPatchPlanLoading(true);
    try {
      const plan = await onPlanPatch(v.id);
      setPatchPlan(plan);
    } catch (err: any) {
      setPatchPlanError(String(err?.message || "Failed to simulate package upgrade"));
    } finally {
      setPatchPlanLoading(false);
    }
  };

  const requestPackagePatch = (grp: PackageGroup) => {
    const target = grp.openItems.find((v) => v.patch_available) || grp.openItems[0];
    if (target) void openPatchPreFlight(target);
  };

  const closePatchModal = () => {
    if (patchApplying) return;
    setPatchTarget(null);
    setPatchPlan(null);
    setPatchPlanError(null);
    setPatchApplyError(null);
  };

  const confirmPatchApply = async (vulnId: string) => {
    if (!onApplyPatch) return;
    setPatchApplyError(null);
    setPatchApplying(true);
    try {
      await onApplyPatch(vulnId);
      setPatchTarget(null);
      setPatchPlan(null);
      setPatchPlanError(null);
      setPatchApplyError(null);
    } catch (err: any) {
      setPatchApplyError(String(err?.message || "Package patch failed"));
    } finally {
      setPatchApplying(false);
    }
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
      <VulnTables
        viewMode={viewMode}
        activeFilter={activeFilter}
        search={search}
        loading={loading}
        error={error}
        showStatusCol={showStatusCol}
        hasMultipleNodes={hasMultipleNodes}
        pagedPackages={pagedPackages}
        pagedCves={pagedCves}
        expanded={expanded}
        busyKey={busyKey}
        totalItems={totalItems}
        filteredCount={filteredVulns.length}
        safePage={safePage}
        totalPages={totalPages}
        startIdx={startIdx}
        endIdx={endIdx}
        unitLabel={unitLabel}
        onToggleExpand={toggleExpand}
        onRunSingleAction={runSingleAction}
        onRunPackageAction={runPackageAction}
        onRequestSingleQuarantine={requestSingleQuarantine}
        onRequestPackageQuarantine={requestPackageQuarantine}
        onRequestSinglePatch={onPlanPatch ? (v) => void openPatchPreFlight(v) : undefined}
        onRequestPackagePatch={onPlanPatch ? requestPackagePatch : undefined}
        onPageChange={setPage}
      />

      <VulnQuarantineModal
        quarantineConfirm={quarantineConfirm}
        onClose={() => setQuarantineConfirm(null)}
      />

      <VulnPatchModal
        opened={Boolean(patchTarget)}
        target={patchTarget}
        plan={patchPlan}
        loading={patchPlanLoading}
        applying={patchApplying}
        error={patchPlanError}
        applyError={patchApplyError}
        onClose={closePatchModal}
        onConfirmApply={confirmPatchApply}
      />
    </Stack>
  );
}
