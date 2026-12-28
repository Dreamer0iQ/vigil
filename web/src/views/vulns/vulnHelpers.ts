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

export interface PackageGroup {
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

export type SmartFilter = "actionable" | "patchable" | "open" | "handled";
export type ViewMode = "packages" | "cves";

export const PAGE_SIZE = 25;

export function isActionableVuln(v: VulnFinding): boolean {
  return v.status === "open" && (Boolean(v.kev) || Boolean(v.exposed) || (Number(v.cvss) || 0) >= 7);
}

export function cveUrl(cve: string): string {
  const id = (cve || "").trim();
  if (id.toUpperCase().startsWith("CVE-")) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}

export function formatCvss(score?: number): string {
  const n = Number(score) || 0;
  return n > 0 ? n.toFixed(1) : "—";
}

export function cvssColor(score?: number): string | undefined {
  const n = Number(score) || 0;
  if (n >= 9) return "var(--vigil-crit)";
  if (n >= 7) return "var(--vigil-warn)";
  if (n > 0) return "var(--vigil-text)";
  return "var(--vigil-subtle)";
}

export function clipVersion(v: string, max = 26): string {
  if (!v) return "";
  return v.length > max ? `${v.slice(0, max - 1)}…` : v;
}

export function buildPackageGroups(items: VulnFinding[]): PackageGroup[] {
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
