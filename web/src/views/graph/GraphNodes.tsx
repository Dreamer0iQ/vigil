import { memo, useEffect, useRef } from "react";
import { Group, Stack, Text } from "@mantine/core";
import {
  ArrowRight,
  Bug,
  Clock,
  Cpu,
  Database,
  Globe,
  HardDrives,
  Prohibit,
  ShieldCheck,
  ShieldSlash,
  ShieldWarning,
  Snowflake,
  Stack as StackIcon,
  TerminalWindow,
  WarningCircle,
} from "@phosphor-icons/react";
import { Handle, NodeProps, Position, useReactFlow } from "@xyflow/react";
import { SentinelLogo } from "../../components/SentinelLogo";
import { fmtAgo, fmtTimeShort, fmtUptime, handleKeyboardActivate } from "../../api";
import { TONE_HEX_DARK, ToneKey, TonePalette } from "./graphTypes";

export function ServiceIcon({ name }: { name?: string }) {
  const n = (name || "").toLowerCase();
  if (n.includes("firewall")) {
    return <ShieldSlash size={14} color="var(--vigil-muted)" />;
  }
  if (n.includes("postgres") || n.includes("mysql") || n.includes("redis")) {
    return <Database size={14} color="var(--vigil-muted)" />;
  }
  if (n.includes("proxy") || n.includes("gost") || n.includes("socks")) {
    return <ShieldWarning size={14} color="var(--vigil-warn)" />;
  }
  if (n.includes("nginx") || n.includes("caddy") || n.includes("php") || n.includes("apache")) {
    return <Globe size={14} color="var(--vigil-muted)" />;
  }
  if (n.includes("ssh")) {
    return <TerminalWindow size={14} color="var(--vigil-muted)" />;
  }
  return <Cpu size={14} color="var(--vigil-muted)" />;
}

export function OutcomeIcon({ icon, color }: { icon: string; color: string }) {
  switch (icon) {
    case "freeze":
      return <Snowflake size={14} color={color} />;
    case "disable":
      return <Prohibit size={14} color={color} />;
    case "firewall":
      return <ShieldSlash size={14} color={color} />;
    case "bug":
      return <Bug size={14} color={color} />;
    case "risk":
      return <WarningCircle size={14} color={color} />;
    default:
      return <ShieldCheck size={14} color={color} />;
  }
}

// ---- Custom Memoized React Flow Nodes (single handle per side, fixed heights matching layout) ----

export const HubNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  return (
    <div className="vigil-flow-card" style={{ width: 236, padding: "14px 16px", position: "relative" }}>
      <Group gap={10} wrap="nowrap" mb={10}>
        <SentinelLogo size={30} />
        <div style={{ minWidth: 0 }}>
          <Text size="sm" fw={600} className="mono" truncate>
            {d.name || "vigil-hub"}
          </Text>
          <Text size="xs" c="dimmed" className="mono" truncate>
            {d.role || "hub"}{d.dbEngine ? ` · ${d.dbEngine}` : ""}
          </Text>
        </div>
      </Group>
      <div style={{ height: 1, background: "var(--vigil-border)", marginBottom: 10 }} />
      <Stack gap={3}>
        <Text size="xs" c="dimmed" className="mono" truncate title={d.model}>
          {d.model || "deterministic"}
        </Text>
        <Text size="xs" c="dimmed" className="mono num">
          Checked {fmtAgo(d.lastMonitoredAt)}
        </Text>
        <Group gap={6} mt={2}>
          <span
            className="vigil-status-dot"
            style={{ background: d.paused ? palette.crit : palette.ok }}
          />
          <Text
            size="xs"
            fw={600}
            className="mono"
            style={{ color: d.paused ? palette.crit : palette.ok }}
          >
            {d.paused ? "Paused" : "Active"}
          </Text>
        </Group>
      </Stack>

      {d.hasChildren && (
        <Handle
          id="out"
          type="source"
          position={Position.Right}
          style={{ borderColor: "var(--vigil-border-strong)" }}
        />
      )}
    </div>
  );
});

export const ChildNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const n = d.node;
  const isBad = n.status === "tampered" || n.status === "offline";
  const accent = isBad ? palette.crit : palette.ok;
  const closedCount =
    (n.closed_incidents_count || 0) +
    (n.mitigated_actions_count || 0) +
    (n.quarantined_vulns_count || 0);

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect node ${n.name} (${n.status || "online"})`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-danger={isBad ? "true" : undefined}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 320,
        minHeight: 88,
        padding: "12px 14px",
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${accent}`,
        opacity: d.dimmed ? 0.25 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: accent }} />
      <Group justify="space-between" wrap="nowrap" gap={8} mb={6}>
        <Group gap={7} wrap="nowrap" style={{ minWidth: 0 }}>
          <HardDrives size={14} color="var(--vigil-muted)" />
          <Text size="xs" fw={600} className="mono" truncate>
            {n.name}
          </Text>
          <Group gap={4} wrap="nowrap">
            <span className="vigil-status-dot" style={{ background: accent }} />
            <Text size="xs" fw={500} className="mono" style={{ color: accent, fontSize: 11 }}>
              {n.status}
            </Text>
          </Group>
        </Group>
        <ArrowRight size={13} color="var(--vigil-subtle)" />
      </Group>

      <Group gap={12} className="mono num" style={{ fontSize: 11, color: "var(--vigil-muted)" }} mb={4}>
        <span>{n.services_count || 0} svc</span>
        <span style={{ color: closedCount > 0 ? palette.ok : undefined }}>{closedCount} closed</span>
        {(n.open_incidents_count || 0) > 0 && (
          <span style={{ color: palette.crit }}>{n.open_incidents_count} open</span>
        )}
      </Group>

      <Text size="xs" c="dimmed" className="mono num" truncate style={{ fontSize: 10.5 }}>
        Checked {fmtAgo(n.last_monitored_at)} · {n.cloud_provider || "no cloud"}
      </Text>
    </div>
  );
});

export const HostAnchorCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const n = d.node || {};
  const isBad = n.status === "tampered" || n.status === "offline";
  const accent = isBad ? palette.crit : palette.ok;

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect host ${n.name || "node"}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-danger={isBad ? "true" : undefined}
      data-selected={d.selected ? "true" : undefined}
      style={{ width: 204, padding: "12px 14px", cursor: "pointer", position: "relative" }}
    >
      <Group gap={8} wrap="nowrap" mb={8}>
        <SentinelLogo size={26} />
        <div style={{ minWidth: 0 }}>
          <Text size="xs" fw={600} className="mono" truncate>
            {n.name || "node"}
          </Text>
          <Group gap={4} wrap="nowrap">
            <span className="vigil-status-dot" style={{ background: accent }} />
            <Text size="xs" fw={500} className="mono" style={{ color: accent, fontSize: 11 }}>
              {n.status || "online"}
            </Text>
          </Group>
        </div>
      </Group>
      <div style={{ height: 1, background: "var(--vigil-border)", marginBottom: 8 }} />
      <Stack gap={2} className="mono num" style={{ fontSize: 10.5, color: "var(--vigil-muted)" }}>
        <div>HB: {fmtAgo(n.last_heartbeat)}</div>
        <div>Monitored: {fmtAgo(n.last_monitored_at)}</div>
        <div>Uptime: {fmtUptime(n.uptime_sec)}</div>
        <div>Cloud: {n.cloud_provider || "none"}</div>
      </Stack>

      {d.hasServices && (
        <Handle
          id="out"
          type="source"
          position={Position.Right}
          style={{ borderColor: accent }}
        />
      )}
    </div>
  );
});

export const ServiceNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const sv = d.service;
  const accent = !sv.active
    ? palette.crit
    : !sv.healthy || d.riskCount > 0
    ? palette.warn
    : palette.ok;

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect service ${sv.name}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 256,
        height: 84,
        padding: "10px 12px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${accent}`,
        opacity: d.dimmed ? 0.22 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: accent }} />

      <Group justify="space-between" wrap="nowrap" gap={6}>
        <Group gap={6} wrap="nowrap" style={{ minWidth: 0 }}>
          <ServiceIcon name={sv.name} />
          <Text size="xs" fw={600} className="mono" truncate>
            {sv.name}
          </Text>
        </Group>
        {sv.exposed && (
          <Text size="xs" fw={500} style={{ color: palette.warn, fontSize: 10.5, flexShrink: 0 }}>
            Public
          </Text>
        )}
      </Group>

      <Group gap={5} wrap="nowrap">
        <Clock size={11} color="var(--vigil-subtle)" />
        <Text size="xs" c="dimmed" className="mono num" style={{ fontSize: 10 }} truncate>
          Checked {fmtAgo(sv.last_monitored_at)} · {fmtTimeShort(sv.last_monitored_at)} UTC
        </Text>
      </Group>

      <Group gap={10} className="mono num" style={{ fontSize: 10.5 }}>
        <span style={{ color: accent, fontWeight: 500 }}>{sv.state}</span>
        {d.closedCount > 0 && <span style={{ color: palette.ok }}>{d.closedCount} closed</span>}
        {d.riskCount > 0 && <span style={{ color: palette.crit }}>{d.riskCount} open</span>}
      </Group>

      {d.hasOutcomes && (
        <Handle
          id="out"
          type="source"
          position={Position.Right}
          style={{ borderColor: d.outAccent || palette.muted }}
        />
      )}
    </div>
  );
});

export const OutcomeNodeCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  const col = palette[d.tone as ToneKey] || palette.muted;

  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect ${d.title}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 304,
        height: 52,
        padding: "0 12px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 10,
        cursor: "pointer",
        position: "relative",
        borderLeft: `3px solid ${col}`,
        opacity: d.dimmed ? 0.22 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: col }} />
      <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
        <OutcomeIcon icon={d.icon} color={col} />
        <div style={{ minWidth: 0 }}>
          <Group gap={6} wrap="nowrap">
            <Text size="xs" fw={500} truncate style={{ color: "var(--vigil-text)" }}>
              {d.title}
            </Text>
            {d.count > 1 && !String(d.title).includes(`(${d.count})`) && !String(d.title).startsWith("+ ") && (
              <span className="vigil-count-chip" style={{ flexShrink: 0 }}>
                ×{d.count}
              </span>
            )}
          </Group>
          {d.subtitle && (
            <Text size="xs" c="dimmed" className="mono" style={{ fontSize: 10 }} truncate>
              {d.subtitle}
            </Text>
          )}
        </div>
      </Group>
      <Text size="xs" c="dimmed" className="mono num" style={{ fontSize: 10, flexShrink: 0 }}>
        {fmtAgo(d.timestamp)}
      </Text>
    </div>
  );
});

export const SummaryCard = memo(({ data }: NodeProps) => {
  const d = data as any;
  const palette: TonePalette = d.palette || TONE_HEX_DARK;
  return (
    <div
      className="vigil-flow-card"
      role="button"
      tabIndex={0}
      aria-label={`Inspect ${d.label}`}
      onKeyDown={(e) => handleKeyboardActivate(e, d.onActivate)}
      data-selected={d.selected ? "true" : undefined}
      style={{
        width: 256,
        height: 52,
        padding: "0 12px",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 8,
        cursor: "pointer",
        position: "relative",
        borderStyle: "dashed",
        opacity: d.dimmed ? 0.22 : 1,
      }}
    >
      <Handle type="target" position={Position.Left} style={{ borderColor: palette.muted }} />
      <Group gap={7} wrap="nowrap" style={{ minWidth: 0 }}>
        <StackIcon size={13} color="var(--vigil-subtle)" />
        <Text size="xs" c="dimmed" fw={500} truncate>
          {d.label}
        </Text>
      </Group>
      <Text size="xs" c="dimmed" className="mono" style={{ fontSize: 10, flexShrink: 0 }}>
        inspect
      </Text>
    </div>
  );
});

export const nodeTypes = {
  hubNode: HubNodeCard,
  childNode: ChildNodeCard,
  hostAnchorNode: HostAnchorCard,
  serviceNode: ServiceNodeCard,
  outcomeNode: OutcomeNodeCard,
  summaryNode: SummaryCard,
};

export function FitViewHelper({ trigger }: { trigger: string }) {
  const { fitView } = useReactFlow();
  const timerRef = useRef<number | null>(null);
  useEffect(() => {
    const run = () => {
      try {
        void fitView({ padding: 0.16, maxZoom: 1.15, duration: 0 });
      } catch {
        // ignore if flow unmounted
      }
    };
    const raf = requestAnimationFrame(() => {
      run();
      timerRef.current = window.setTimeout(run, 120);
    });
    return () => {
      cancelAnimationFrame(raf);
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, [fitView, trigger]);
  return null;
}
