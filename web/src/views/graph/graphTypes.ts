import { humanizeActionLabel } from "../../api";

export interface GraphViewProps {
  overview: any;
  nodeDetail: any;
  overviewLoading?: boolean;
  overviewError?: string | null;
  nodeLoading?: boolean;
  nodeError?: string | null;
  selectedNodeId: string | null;
  onSelectNode: (id: string | null) => void;
  onRefresh: () => void;
  onOpenIncident: (incidentId: string) => void;
  onUndoAction: (actionId: string) => Promise<boolean> | void;
}

export function isGraphMitigationUndoable(data: any): boolean {
  if (!data?.can_undo) return false;
  if (!data.undo_expires_at) return true;
  const exp = Date.parse(String(data.undo_expires_at));
  return Number.isFinite(exp) && exp > Date.now();
}

export interface RawOutcome {
  id: string;
  kind: "mitigation" | "risk";
  data: any;
  serviceId: string;
  cls: ReturnType<typeof classifyOutcome>;
}

export interface AggregatedOutcome {
  id: string;
  kind: "mitigation" | "risk";
  serviceId: string;
  title: string;
  subtitle?: string;
  edgeLabel: string;
  tone: ToneKey;
  dashed: boolean;
  icon: string;
  count: number;
  latestTimestamp: string;
  items: RawOutcome[];
}

export type InspectorItem =
  | { kind: "node"; data: any }
  | { kind: "service"; data: any; outcomes: AggregatedOutcome[] }
  | { kind: "outcome_group"; group: AggregatedOutcome }
  | { kind: "quiet_summary"; services: any[] };

export const TONE_HEX_DARK = {
  ok: "#22c55e",
  blue: "#3b82f6",
  teal: "#14b8a6",
  crit: "#ff4545",
  warn: "#f5a623",
  muted: "#71717a",
} as const;

export const TONE_HEX_LIGHT = {
  ok: "#15803d",
  blue: "#1d4ed8",
  teal: "#0f766e",
  crit: "#b91c1c",
  warn: "#b45309",
  muted: "#52525b",
} as const;

export type ToneKey = keyof typeof TONE_HEX_DARK;
export type TonePalette = Record<ToneKey, string>;

export const MAX_QUIET_SERVICES_ALL = 20;
export const MAX_OUTCOME_CARDS_PER_SVC = 5;
export const EDGE_LABEL_HIDE_THRESHOLD = 6;

export function clip(s: string | undefined, max: number): string {
  const str = (s || "").trim();
  if (str.length <= max) return str;
  return str.slice(0, max - 1) + "…";
}

export function formatActionSummary(actionType?: string, target?: string, fallback?: string): string {
  const label = humanizeActionLabel(actionType);
  const tgt = String(target || "").trim();
  if (tgt) return `${label} → ${tgt}`;
  if (actionType) return label;
  return String(fallback || label);
}

export function classifyOutcome(
  kind: "mitigation" | "risk",
  data: any
): { edgeLabel: string; tone: ToneKey; dashed: boolean; shortTitle: string; icon: string } {
  if (kind === "risk") {
    const sev = String(data.severity || "").toLowerCase();
    const isCrit = sev === "critical" || data.verdict === "compromise";
    const isVuln = data.kind === "vuln";
    const title = isVuln ? `Open ${clip(data.title, 26)}` : clip(data.title, 28);
    return {
      edgeLabel: isVuln ? (data.kev ? "KEV" : "CVE") : isCrit ? "CRITICAL" : "RISK",
      tone: isCrit ? "crit" : "warn",
      dashed: true,
      shortTitle: title,
      icon: isVuln ? "bug" : "risk",
    };
  }
  const act = String(data.action_type || "").toLowerCase();
  if (data.kind === "action") {
    const label = humanizeActionLabel(data.action_type);
    const tgt = clip(data.target || "", 18);
    const shortTitle = tgt ? clip(`${label} → ${tgt}`, 30) : clip(label, 30);
    if (act.includes("freeze")) {
      return { edgeLabel: "FREEZE", tone: "blue", dashed: false, shortTitle, icon: "freeze" };
    }
    if (act.includes("disable")) {
      return { edgeLabel: "DISABLE", tone: "blue", dashed: false, shortTitle, icon: "disable" };
    }
    if (act.includes("drop") || act.includes("block") || act.includes("ban")) {
      return { edgeLabel: "FIREWALL", tone: "blue", dashed: false, shortTitle, icon: "firewall" };
    }
    if (act.includes("kill")) {
      return { edgeLabel: "KILL", tone: "blue", dashed: false, shortTitle, icon: "disable" };
    }
    if (act.includes("restart")) {
      return { edgeLabel: "RESTART", tone: "blue", dashed: false, shortTitle, icon: "shield" };
    }
    return { edgeLabel: "POLICY", tone: "blue", dashed: false, shortTitle, icon: "shield" };
  }
  if (data.kind === "vuln") {
    const cve = String(data.summary || "").match(/CVE-\d{4}-\d+/i)?.[0] || "CVE";
    const isKev = Boolean(data.kev) || String(data.summary || "").toUpperCase().includes("KEV");
    return {
      edgeLabel: isKev ? "KEV QUARANTINE" : "QUARANTINE",
      tone: "teal",
      dashed: false,
      shortTitle: `Quarantined ${cve}`,
      icon: "bug",
    };
  }
  const st = String(data.status || "").toUpperCase();
  const src = String(data.target || "").toUpperCase();
  return {
    edgeLabel: src === "FANOTIFY" ? "FANOTIFY" : src === "EXPOSURE" ? "EXPOSURE" : st === "CONTAINED" ? "CONTAINED" : "RESOLVED",
    tone: "ok",
    dashed: false,
    shortTitle: clip(data.summary, 28),
    icon: "shield",
  };
}

export function outcomeGroupKey(o: RawOutcome): { key: string; groupLabel?: string } {
  // Collapse all open CVEs on a service into one clean card
  if (o.kind === "risk" && o.data.kind === "vuln") {
    return { key: "risk:vuln", groupLabel: "Open CVEs" };
  }
  // Collapse all quarantined CVEs on a service into one clean card
  if (o.kind === "mitigation" && o.data.kind === "vuln") {
    return { key: "mit:vuln", groupLabel: "Quarantined CVEs" };
  }
  // Collapse actions of the same action_type
  if (o.kind === "mitigation" && o.data.kind === "action") {
    const act = String(o.data.action_type || "policy").toLowerCase();
    return { key: `mit:action:${act}` };
  }
  // Collapse incidents/risks/mitigations with identical title (e.g., BINARY_SHA256_CHANGED x53)
  const rawTitle = String(o.data.title || o.data.summary || o.cls.shortTitle || "").trim();
  const norm = rawTitle.toLowerCase();
  if (norm) {
    return { key: `${o.kind}:title:${norm}` };
  }
  const src = String(o.data.target || o.data.source || o.data.kind || "event").toLowerCase();
  return { key: `${o.kind}:cat:${src}` };
}

export function aggregateServiceOutcomes(serviceId: string, rawItems: RawOutcome[]): AggregatedOutcome[] {
  if (rawItems.length === 0) return [];

  const buckets = new Map<string, { groupLabel?: string; items: RawOutcome[] }>();
  for (const item of rawItems) {
    const { key, groupLabel } = outcomeGroupKey(item);
    const existing = buckets.get(key);
    if (!existing) {
      buckets.set(key, { groupLabel, items: [item] });
    } else {
      existing.items.push(item);
    }
  }

  const groups: AggregatedOutcome[] = [];
  for (const [bKey, { groupLabel, items }] of buckets.entries()) {
    items.sort((a, b) => {
      if (a.cls.tone === "crit" && b.cls.tone !== "crit") return -1;
      if (b.cls.tone === "crit" && a.cls.tone !== "crit") return 1;
      return (Date.parse(b.data.timestamp || "") || 0) - (Date.parse(a.data.timestamp || "") || 0);
    });

    const lead = items[0];
    const hasCrit = items.some((i) => i.cls.tone === "crit");
    const tone: ToneKey = hasCrit ? "crit" : lead.cls.tone;

    let title = lead.cls.shortTitle;
    let subtitle: string | undefined;

    if (bKey === "risk:vuln") {
      const kevCount = items.filter((i) => Boolean(i.data.kev)).length;
      const patchCount = items.filter((i) => Boolean(i.data.patch_available)).length;
      title = items.length === 1 ? lead.cls.shortTitle : `Open CVEs (${items.length})`;
      if (kevCount > 0) subtitle = `${kevCount} KEV`;
      else if (patchCount > 0) subtitle = `${patchCount} patchable`;
    } else if (bKey === "mit:vuln") {
      title = items.length === 1 ? lead.cls.shortTitle : `Quarantined CVEs (${items.length})`;
    } else if (bKey.startsWith("mit:action:") && items.length > 1) {
      const act = String(lead.data.action_type || "").toLowerCase();
      if (act.includes("drop") || act.includes("block") || act.includes("ban")) {
        title = `Firewall blocks (${items.length})`;
      } else if (act.includes("freeze")) {
        title = `Frozen processes (${items.length})`;
      } else if (act.includes("disable")) {
        title = `Disabled services (${items.length})`;
      } else {
        title = `${clip(humanizeActionLabel(lead.data.action_type), 22)} (${items.length})`;
      }
    } else if (groupLabel && items.length > 1) {
      title = `${groupLabel} (${items.length})`;
    }

    groups.push({
      id: `grp:${serviceId}:${bKey}`,
      kind: lead.kind,
      serviceId,
      title,
      subtitle,
      edgeLabel: lead.cls.edgeLabel,
      tone,
      dashed: lead.cls.dashed,
      icon: lead.cls.icon,
      count: items.length,
      latestTimestamp: lead.data.timestamp || "",
      items,
    });
  }

  groups.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "risk" ? -1 : 1;
    if (a.tone === "crit" && b.tone !== "crit") return -1;
    if (b.tone === "crit" && a.tone !== "crit") return 1;
    if (b.count !== a.count) return b.count - a.count;
    return (Date.parse(b.latestTimestamp) || 0) - (Date.parse(a.latestTimestamp) || 0);
  });

  // Strictly cap to MAX_OUTCOME_CARDS_PER_SVC (5): keep top 4 + 1 clean combined overflow card
  if (groups.length <= MAX_OUTCOME_CARDS_PER_SVC) {
    return groups;
  }

  const head = groups.slice(0, MAX_OUTCOME_CARDS_PER_SVC - 1);
  const tail = groups.slice(MAX_OUTCOME_CARDS_PER_SVC - 1);
  const tailItems = tail.flatMap((g) => g.items);
  const hasRisk = tail.some((g) => g.kind === "risk");
  const hasCrit = tail.some((g) => g.tone === "crit");
  const latestTs = tail.reduce((best, g) => {
    return (Date.parse(g.latestTimestamp) || 0) > (Date.parse(best) || 0) ? g.latestTimestamp : best;
  }, tail[0].latestTimestamp);

  head.push({
    id: `grp:${serviceId}:more`,
    kind: hasRisk ? "risk" : "mitigation",
    serviceId,
    title: `+ ${tailItems.length} more ${hasRisk ? "events" : "mitigations"}`,
    subtitle: `${tail.length} groups`,
    edgeLabel: hasRisk ? "MORE RISKS" : "MORE",
    tone: hasCrit ? "crit" : hasRisk ? "warn" : "muted",
    dashed: hasRisk,
    icon: hasRisk ? "risk" : "shield",
    count: tailItems.length,
    latestTimestamp: latestTs,
    items: tailItems,
  });

  return head;
}
