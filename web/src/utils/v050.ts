export interface IncidentLike {
  id?: string;
  node_id?: string;
  title?: string;
  source?: string;
  status?: string;
  fingerprint?: string;
  created_at?: string;
  updated_at?: string;
  [key: string]: any;
}

export interface GroupedIncident<T extends IncidentLike = any> {
  key: string;
  latest: T;
  count: number;
  latestTs: number;
  ids: string[];
}

/**
 * Computes a collision-safe grouping key for an incident row.
 *
 * Distinct incidents with different fingerprints are NEVER collapsed under title.
 * Grouping applies ONLY when fingerprint is non-empty (`${node}||${fingerprint}||${status}`);
 * when fingerprint is empty, each incident stays in its own unique group (`id:${id}`).
 */
export function incidentGroupKey(inc: IncidentLike, fallbackIdx = 0): string {
  const node = String(inc?.node_id || "local").trim() || "local";
  const fingerprint = String(inc?.fingerprint || "").trim();
  const status = String(inc?.status || "open").trim().toLowerCase() || "open";
  if (fingerprint) {
    return `${node}||${fingerprint}||${status}`;
  }
  const id = String(inc?.id || "").trim();
  return id ? `id:${id}` : `idx:${fallbackIdx}`;
}

export function groupIncidents<T extends IncidentLike>(incidents: readonly T[]): GroupedIncident<T>[] {
  const map = new Map<string, GroupedIncident<T>>();
  for (let idx = 0; idx < incidents.length; idx++) {
    const inc = incidents[idx];
    const key = incidentGroupKey(inc, idx);
    const ts = Date.parse(inc.updated_at || inc.created_at || "") || 0;
    const id = String(inc?.id || "").trim();

    const existing = map.get(key);
    if (!existing) {
      map.set(key, {
        key,
        latest: inc,
        count: 1,
        latestTs: ts,
        ids: id ? [id] : [],
      });
    } else {
      existing.count += 1;
      if (id && !existing.ids.includes(id)) {
        existing.ids.push(id);
      }
      if (ts >= existing.latestTs) {
        existing.latest = inc;
        existing.latestTs = ts;
      }
    }
  }

  return Array.from(map.values()).sort((a, b) => b.latestTs - a.latestTs);
}

export interface BulkActionFailure {
  id: string;
  message: string;
  status?: number;
}

export interface BulkActionResult {
  total: number;
  completed: number;
  failed: BulkActionFailure[];
  auditWarnings: string[];
  authError: unknown | null;
}

/**
 * Executes bulk vulnerability actions strictly sequentially (1 at a time) so
 * backend per-vuln/unit locks and audit logging never contend. Captures partial
 * failures and any backend `audit_warning` strings cleanly; aborts early on 401.
 */
export async function runSequentialBulkAction(
  ids: readonly string[],
  runOne: (id: string) => Promise<any>
): Promise<BulkActionResult> {
  const result: BulkActionResult = {
    total: ids.length,
    completed: 0,
    failed: [],
    auditWarnings: [],
    authError: null,
  };
  const seenWarnings = new Set<string>();

  for (const id of ids) {
    try {
      const res = await runOne(id);
      result.completed += 1;
      const warn = typeof res?.audit_warning === "string" ? res.audit_warning.trim() : "";
      if (warn && !seenWarnings.has(warn)) {
        seenWarnings.add(warn);
        result.auditWarnings.push(warn);
      }
    } catch (err: any) {
      if (err?.status === 401) {
        result.authError = err;
        break;
      }
      const msg =
        err?.name === "TimeoutError"
          ? "Request timed out"
          : String(err?.message || "Request failed");
      result.failed.push({
        id,
        message: msg,
        status: typeof err?.status === "number" ? err.status : undefined,
      });
    }
  }

  return result;
}

export function formatBulkVulnToast(
  act: string,
  res: BulkActionResult
): { text: string; kind: "ok" | "err" } {
  const noun = (n: number) => (n === 1 ? "finding" : "findings");
  const warnSuffix =
    res.auditWarnings.length > 0
      ? ` (audit warning: ${res.auditWarnings[0]}${
          res.auditWarnings.length > 1 ? ` +${res.auditWarnings.length - 1} more` : ""
        })`
      : "";

  if (res.failed.length === 0) {
    if (res.auditWarnings.length > 0) {
      return {
        text: `Updated ${res.completed} ${noun(res.completed)}${warnSuffix}`,
        kind: "err",
      };
    }
    return {
      text: `Updated ${res.completed} ${noun(res.completed)}`,
      kind: "ok",
    };
  }

  const firstErr = res.failed[0]?.message || "request failed";
  if (res.completed > 0) {
    return {
      text: `Updated ${res.completed}/${res.total} ${noun(res.total)}; ${res.failed.length} failed (${firstErr})${warnSuffix}`,
      kind: "err",
    };
  }

  return {
    text: `Bulk ${act} failed for ${res.failed.length} ${noun(res.failed.length)}: ${firstErr}`,
    kind: "err",
  };
}

export interface SSEBackoffState {
  openedOnce: boolean;
  consecutiveErrors: number;
}

export function computeSSEBackoffMs(consecutiveErrors: number): number {
  const exp = Math.min(3, Math.max(0, consecutiveErrors - 2));
  return Math.min(30000, 5000 * Math.pow(2, exp));
}

export function shouldBackoffAfterSSEProbe(
  state: SSEBackoffState,
  streamClosed = false
): boolean {
  return !state.openedOnce && (state.consecutiveErrors >= 2 || streamClosed);
}
