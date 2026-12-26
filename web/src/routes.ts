export type SettingsSubTab = "providers" | "audit" | "trace";

export const VALID_TABS = new Set(["overview", "graph", "incidents", "vulns", "cron", "nodes", "settings"]);
export const VALID_SETTINGS_TABS = new Set<SettingsSubTab>(["providers", "audit", "trace"]);

export interface ParsedHashRoute {
  tab: string;
  nodeId: string | null;
  settingsTab: SettingsSubTab;
  incidentId: string | null;
}

export function parseUrlHash(rawHash: string): ParsedHashRoute {
  const cleaned = rawHash.replace(/^#\/?/, "").trim();
  if (!cleaned) {
    return { tab: "overview", nodeId: null, settingsTab: "providers", incidentId: null };
  }
  const slashIdx = cleaned.indexOf("/");
  if (slashIdx > 0) {
    const head = cleaned.slice(0, slashIdx).toLowerCase();
    const rest = cleaned.slice(slashIdx + 1).trim();
    if (head === "graph" && rest) {
      let decoded = rest;
      try {
        decoded = decodeURIComponent(rest);
      } catch {
        // keep raw segment
      }
      return { tab: "graph", nodeId: decoded, settingsTab: "providers", incidentId: null };
    }
    if (head === "settings") {
      const sub = rest.toLowerCase() as SettingsSubTab;
      const validSub: SettingsSubTab = VALID_SETTINGS_TABS.has(sub) ? sub : "providers";
      return { tab: "settings", nodeId: null, settingsTab: validSub, incidentId: null };
    }
    if (head === "incidents" && rest) {
      let decoded = rest;
      try {
        decoded = decodeURIComponent(rest);
      } catch {
        // keep raw segment
      }
      return { tab: "incidents", nodeId: null, settingsTab: "providers", incidentId: decoded };
    }
    if (VALID_TABS.has(head)) {
      return { tab: head, nodeId: null, settingsTab: "providers", incidentId: null };
    }
    return { tab: "overview", nodeId: null, settingsTab: "providers", incidentId: null };
  }
  const lower = cleaned.toLowerCase();
  if (VALID_TABS.has(lower)) {
    return { tab: lower, nodeId: null, settingsTab: "providers", incidentId: null };
  }
  return { tab: "overview", nodeId: null, settingsTab: "providers", incidentId: null };
}

export function buildUrlHash(
  tab: string,
  opts?: { nodeId?: string | null; settingsTab?: SettingsSubTab; incidentId?: string | null }
): string {
  const safeTab = VALID_TABS.has(tab) ? tab : "overview";
  if (safeTab === "graph" && opts?.nodeId) {
    return `#graph/${encodeURIComponent(opts.nodeId)}`;
  }
  if (safeTab === "settings") {
    const sub = opts?.settingsTab && VALID_SETTINGS_TABS.has(opts.settingsTab) ? opts.settingsTab : "providers";
    return `#settings/${sub}`;
  }
  if (safeTab === "incidents" && opts?.incidentId) {
    return `#incidents/${encodeURIComponent(opts.incidentId)}`;
  }
  return `#${safeTab}`;
}

export function formatTabCount(n: number): string {
  if (n > 99) return "99+";
  return String(n);
}
