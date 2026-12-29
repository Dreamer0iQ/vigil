export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export const DEFAULT_API_TIMEOUT_MS = 30000;

export async function api<T = any>(
  path: string,
  opts: { method?: string; body?: unknown; signal?: AbortSignal; timeoutMs?: number } = {}
): Promise<T> {
  const headers: Record<string, string> = {};
  const timeoutMs = opts.timeoutMs ?? DEFAULT_API_TIMEOUT_MS;
  const timeoutSignal =
    typeof AbortSignal !== "undefined" &&
    typeof AbortSignal.timeout === "function" &&
    timeoutMs > 0
      ? AbortSignal.timeout(timeoutMs)
      : undefined;
  let signal: AbortSignal | undefined = opts.signal;
  if (signal && timeoutSignal) {
    signal =
      typeof AbortSignal.any === "function"
        ? AbortSignal.any([signal, timeoutSignal])
        : signal;
  } else if (!signal) {
    signal = timeoutSignal;
  }
  const init: RequestInit = {
    method: opts.method || "GET",
    credentials: "same-origin",
    headers,
    ...(signal ? { signal } : {}),
  };
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const resp = await fetch(path, init);
  let data: any = null;
  const ct = resp.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
  }
  if (!resp.ok) {
    const msg = (data && (data.error || data.message)) || `HTTP ${resp.status}`;
    throw new ApiError(msg, resp.status);
  }
  return data as T;
}

export function fmtBytes(bytes?: number): string {
  const n = Number(bytes) || 0;
  if (n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / Math.pow(1024, i)).toFixed(i >= 2 ? 1 : 0)} ${units[i]}`;
}

export function fmtUSD(v?: number, decimals?: number): string {
  const n = Number(v) || 0;
  const d = decimals === undefined ? (n > 0 && n < 0.01 ? 4 : 2) : decimals;
  return `$${n.toFixed(d)}`;
}

export function fmtNum(v?: number): string {
  return (Number(v) || 0).toLocaleString();
}

export function fmtTimeShort(iso?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return "—";
  return d.toISOString().slice(11, 19);
}

export function fmtAgo(iso?: string): string {
  if (!iso) return "never";
  const d = new Date(iso);
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return "never";
  const diff = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

export function fmtUptime(sec?: number): string {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s === 0) return "—";
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function fmtRemaining(iso?: string, nowMs = Date.now()): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "—";
  const diff = Math.floor((d.getTime() - nowMs) / 1000);
  if (diff <= 0) return "expired";
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ${diff % 60}s`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ${Math.floor((diff % 3600) / 60)}m`;
  return `${Math.floor(diff / 86400)}d`;
}

export function sevColor(sev?: string): string {
  switch ((sev || "").toLowerCase()) {
    case "critical":
    case "compromise":
    case "tampered":
    case "offline":
    case "open":
      return "red";
    case "attack":
      return "orange";
    case "high":
    case "warn":
    case "warning":
    case "pressure":
    case "restarting":
      return "yellow";
    case "quarantined":
      return "teal";
    case "ok":
    case "online":
    case "resolved":
    case "contained":
    case "active":
    case "confirmed":
    case "fixed":
      return "green";
    case "applied":
    case "info":
      return "blue";
    default:
      return "gray";
  }
}

export const ACTION_LABEL_MAP: Record<string, string> = {
  restart_container: "Restart container",
  block_ip: "Block IP",
  unblock_ip: "Unblock IP",
  ban_ip: "Ban IP",
  nft_ban: "NFTables ban",
  freeze_process: "Freeze process",
  process_freeze: "Freeze process",
  unfreeze_process: "Unfreeze process",
  kill_process: "Kill process",
  restart_service: "Restart service",
  stop_service: "Stop service",
  start_service: "Start service",
  disable_service: "Disable service",
  firewall_action: "Firewall action",
  firewall_block: "Block IP",
  firewall_close_port: "Close firewall port",
  systemd_action: "Systemd action",
  systemd_stop: "Stop service",
  systemd_disable: "Disable service",
  systemd_restart: "Restart service",
  docker_action: "Docker action",
  docker_restart: "Restart container",
  crowdsec_ban: "CrowdSec ban",
  patch_package: "Patch package",
  clean_cache: "Clean package cache",
  vuln_quarantine: "Quarantine service",
  vuln_restore: "Restore service",
  node_repin: "Re-pin node binary",
  node_unquarantine: "Unquarantine node",
  node_set_cloud: "Update cloud binding",
  disk_hygiene: "Disk hygiene",
  cloud_firewall_lock: "Cloud firewall lock",
  autonomous_cloud_lock: "Autonomous cloud lock",
  cloud_snapshot: "Cloud snapshot",
  cloud_power_off: "Cloud power off",
  cloud_suspend: "Cloud suspend",
  cloud_snap_off: "Cloud snapshot & power off",
  firewall_lock: "Cloud firewall lock",
  snap_off: "Cloud snapshot & power off",
  autonomy_toggle: "Toggle autonomous mode",
  ai_mode_change: "Change AI mode",
};

export function humanizeActionLabel(raw?: string): string {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "Policy action";
  const key = trimmed.toLowerCase();
  if (Object.hasOwn(ACTION_LABEL_MAP, key)) return ACTION_LABEL_MAP[key];
  const words = trimmed.split("_").filter(Boolean);
  if (words.length === 0) return trimmed;
  return words
    .map((w, idx) => {
      const lower = w.toLowerCase();
      if (
        lower === "ip" ||
        lower === "ips" ||
        lower === "ssh" ||
        lower === "cve" ||
        lower === "pid" ||
        lower === "dns" ||
        lower === "http" ||
        lower === "tls"
      ) {
        return lower.toUpperCase();
      }
      return idx === 0 ? lower.charAt(0).toUpperCase() + lower.slice(1) : lower;
    })
    .join(" ");
}

export const NON_REVERSIBLE_ACTION_TYPES = new Set([
  "systemd_restart",
  "docker_restart",
  "kill_process",
  "patch_package",
  "clean_cache",
  "vuln_quarantine",
  "vuln_restore",
  "node_repin",
  "node_unquarantine",
  "node_set_cloud",
  "cloud_snap_off",
  "cloud_snapshot",
  "cloud_power_off",
  "cloud_suspend",
  "autonomy_toggle",
  "ai_mode_change",
]);

export function canUndoAction(a: any, nowMs = Date.now()): boolean {
  if (!a) return false;
  if (typeof a.can_undo === "boolean" && !a.can_undo) return false;
  if (String(a.status || "").trim().toLowerCase() !== "applied") return false;
  if (NON_REVERSIBLE_ACTION_TYPES.has(String(a.action_type || "").trim().toLowerCase())) {
    return false;
  }
  if (!a.undo_expires_at) return false;
  const exp = Date.parse(String(a.undo_expires_at));
  return Number.isFinite(exp) && exp > nowMs;
}

export function canConfirmAction(a: any, nowMs = Date.now()): boolean {
  if (!a) return false;
  if (typeof a.can_confirm === "boolean" && !a.can_confirm) return false;
  if (String(a.status || "").trim().toLowerCase() !== "applied") return false;
  if (!a.deadman_expires_at) return false;
  const exp = Date.parse(String(a.deadman_expires_at));
  return Number.isFinite(exp) && exp > nowMs;
}

export function canQuarantineVuln(v: { service?: string } | null | undefined): boolean {
  return Boolean(String(v?.service || "").trim());
}

export function canPatchVuln(v: { status?: string } | null | undefined): boolean {
  return String(v?.status || "").trim().toLowerCase() === "open";
}

export interface VulnPatchPlan {
  vuln_id: string;
  node_id: string;
  cve: string;
  package: string;
  current_version?: string;
  target_version?: string;
  ecosystem?: string;
  service?: string;
  affected_vuln_ids?: string[];
  affected_cves?: string[];
  can_patch: boolean;
  safe_to_apply: boolean;
  risk_level: string;
  verdict: string;
  analyzed_by: string;
  package_manager?: string;
  resolved_packages?: string[];
  upgraded_packages?: string[];
  removed_packages?: string[];
  reverse_deps?: string[];
  affected_services?: string[];
  requires_restart?: boolean;
  requires_reboot?: boolean;
  major_version_jump?: boolean;
  summary: string;
  breaking_risks?: string[];
  post_check_steps?: string[];
  dry_run_excerpt?: string;
}

export interface VulnPatchResult {
  ok: boolean;
  vuln_id: string;
  node_id: string;
  package: string;
  package_manager?: string;
  resolved_packages?: string[];
  upgraded: boolean;
  action_id?: string;
  fixed_vuln_ids?: string[];
  fixed_count: number;
  post_check_ok: boolean;
  post_check_summary: string;
  audit_warning?: string;
  output?: string;
}

export const SSE_EVENTS = [
  "ready",
  "agent_step",
  "signal",
  "signed_event",
  "incident",
  "incident_created",
  "incident_updated",
  "node_online",
  "node_offline",
  "node_repinned",
  "node_updated",
  "heartbeat",
  "mayday",
  "metrics",
  "audit",
  "killswitch",
  "autonomy_updated",
  "ai_mode_updated",
  "vuln",
  "vuln_scan",
  "hunt",
  "scan",
  "deploy_phase",
  "disk_hygiene",
  "cloud_action",
  "config_updated",
  "message",
];

export function extractBooleanSSEField(parsed: any, key: string): boolean | null {
  if (parsed && typeof parsed[key] === "boolean") return parsed[key];
  if (parsed?.payload && typeof parsed.payload[key] === "boolean") return parsed.payload[key];
  return null;
}

export function extractStringSSEField(parsed: any, key: string): string | null {
  if (parsed && typeof parsed[key] === "string") return parsed[key];
  if (parsed?.payload && typeof parsed.payload[key] === "string") return parsed.payload[key];
  return null;
}

export type AIMode = "eco" | "balanced" | "deep";

export function normalizeAIMode(raw?: string | null): AIMode {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "eco" || s === "balanced" || s === "deep") return s;
  return "balanced";
}

export const AI_MODE_OPTIONS: ReadonlyArray<{
  value: AIMode;
  label: string;
  shortDesc: string;
  detail: string;
}> = [
  {
    value: "eco",
    label: "Eco",
    shortDesc: "Min spend · Protected Core + Clean AI",
    detail:
      "Routes routine brute-force, service outages, non-OOM survival alerts, and non-KEV CVEs to $0 deterministic triage/auto-ban, disables thinking on routine turns, and executes single-step template resolves directly. Protected Security Core & Disk Clean still use AI.",
  },
  {
    value: "balanced",
    label: "Balanced",
    shortDesc: "Optimal · LLM without excess thinking",
    detail:
      "Uses AI for outages, vulns, disk hygiene, and real incidents while keeping thinking enabled only for critical/intrusion, threat hunts, and chat, and using $0 fast-path for confirmed high-volume ssh_brute & 404 traversal noise.",
  },
  {
    value: "deep",
    label: "Deep",
    shortDesc: "Full coverage · Deep thinking ON",
    detail:
      "Runs full LLM investigation, DeepSeek thinking reasoning, full 6-turn budgets, and mandatory LLM verification across all eligible alerts.",
  },
];

export const NON_RESOLVABLE_INCIDENT_STATUSES = new Set([
  "resolved",
  "contained",
  "muted",
  "ignored",
  "false_positive",
  "resolving",
]);

export function isIncidentResolvable(inc?: {
  status?: string;
  source?: string;
  can_resolve?: boolean;
  recommended_action?: string;
  planned_actions?: unknown[];
} | null): boolean {
  if (!inc) return false;
  const st = String(inc.status || "").trim().toLowerCase();
  if (st !== "open") return false;
  const src = String(inc.source || "").trim().toLowerCase();
  const act = String(inc.recommended_action || "").trim().toLowerCase();
  const plannedCount = Array.isArray(inc.planned_actions) ? inc.planned_actions.length : 0;
  if (src === "threat_hunt" && plannedCount === 0) {
    if (act === "" || act === "resolve" || act === "manual" || act === "none" || act === "ignore") {
      return false;
    }
  }
  return true;
}

export function isIncidentResolutionDisabled(
  status?: string,
  id?: string,
  resolvingIds?: ReadonlySet<string>,
  inc?: {
    source?: string;
    can_resolve?: boolean;
    recommended_action?: string;
    planned_actions?: unknown[];
  } | null
): boolean {
  if (id && resolvingIds?.has(id)) return true;
  if (NON_RESOLVABLE_INCIDENT_STATUSES.has(String(status || "").trim().toLowerCase())) return true;
  if (inc && !isIncidentResolvable({ status, ...inc })) return true;
  return false;
}

export function humanizeIncidentTitle(inc?: {
  title?: string;
  source?: string;
  node_id?: string;
  verdict?: string;
  severity?: string;
  summary?: string;
  evidence?: string;
} | null): string {
  const raw = String(inc?.title || "").trim();
  if (!raw) {
    return inc?.source ? `${inc.source} alert` : "Security incident";
  }
  const lower = raw.toLowerCase();
  const src = String(inc?.source || "").trim().toLowerCase();

  if (lower.startsWith("mayday:") || lower.includes(" accessed (")) {
    let targetLabel = "Protected file";
    if (lower.includes("config.yaml") || lower.includes("/etc/vigil")) {
      targetLabel = "Vigil config";
    } else if (lower.includes("vigil.env") || lower.includes(".env")) {
      targetLabel = "Env secrets file";
    } else if (lower.includes("ephemeral_web_token")) {
      targetLabel = "Web session token";
    } else if (lower.includes(".key") || lower.includes(".pem") || lower.includes("/keys/")) {
      targetLabel = "Private key";
    } else if (lower.includes("canary")) {
      targetLabel = "Canary file";
    }

    let verb = "accessed";
    if (lower.includes("modified") || lower.includes("written")) {
      verb = "modified";
    } else if (lower.includes("deleted") || lower.includes("removed")) {
      verb = "deleted";
    } else if (inc?.evidence) {
      try {
        const ev = JSON.parse(String(inc.evidence));
        const acc = String(ev?.access || "").trim().toLowerCase();
        if (acc === "write" || acc === "modify") verb = "modified";
        else if (acc === "delete" || acc === "unlink") verb = "deleted";
      } catch {
        // Ignore non-JSON evidence.
      }
    }

    const m = /by\s+PID\s+\d+\s*\(([^)]+)\)/i.exec(raw);
    const proc = m?.[1]?.trim() || "";
    if (proc && proc.toLowerCase() !== "unknown") {
      return `${targetLabel} ${verb} by ${proc}`;
    }
    if (lower.includes("by pid")) {
      return `${targetLabel} ${verb}`;
    }
  }

  if (src === "threat_hunt" && lower.startsWith("threat hunt:")) {
    const node = raw.slice("threat hunt:".length).trim() || String(inc?.node_id || "").trim();
    const verdict = String(inc?.verdict || "").trim().toLowerCase();
    const summaryLower = String(inc?.summary || "").toLowerCase();
    if (verdict === "benign_noise") {
      return node ? `Host cleanliness check clean (${node})` : "Host cleanliness check clean";
    }
    if (verdict === "compromise" || verdict === "attack") {
      return node ? `Active threat hunt alert (${node})` : "Active threat hunt alert";
    }
    if (verdict === "misconfig") {
      if (summaryLower.includes("hygiene") || summaryLower.includes("hardening") || summaryLower.includes("sshd")) {
        return node ? `Host hardening findings (${node})` : "Host hardening findings";
      }
      return node ? `Security hygiene report (${node})` : "Security hygiene report";
    }
    return node ? `Threat hunt report (${node})` : "Threat hunt report";
  }

  return raw;
}

export interface KeyboardActivationEvent {
  key: string;
  target: EventTarget | null;
  currentTarget: EventTarget | null;
  preventDefault: () => void;
}

export function handleKeyboardActivate(
  e: KeyboardActivationEvent,
  onActivate?: () => void,
  opts?: { selfOnly?: boolean }
): boolean {
  if (!onActivate) return false;
  if (opts?.selfOnly && e.target !== e.currentTarget) return false;
  if (e.key === "Enter" || e.key === " " || e.key === "Spacebar") {
    e.preventDefault();
    onActivate();
    return true;
  }
  return false;
}
