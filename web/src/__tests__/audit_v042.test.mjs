import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { api, DEFAULT_API_TIMEOUT_MS } from "../api.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "../..");

test("api() attaches default AbortSignal.timeout(30000) and honors caller AbortSignal", async () => {
  assert.equal(DEFAULT_API_TIMEOUT_MS, 30000);

  const origFetch = globalThis.fetch;
  try {
    let seenSignal = null;
    globalThis.fetch = async (_url, init) => {
      seenSignal = init?.signal ?? null;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const res = await api("/api/health");
    assert.deepEqual(res, { ok: true });
    assert.ok(seenSignal instanceof AbortSignal, "api() must pass a default AbortSignal timeout to fetch");
    assert.equal(seenSignal.aborted, false);

    // Caller AbortController cancellation aborts the combined signal cleanly.
    const ctrl = new AbortController();
    ctrl.abort();
    let seenCallerSignal = null;
    globalThis.fetch = async (_url, init) => {
      seenCallerSignal = init?.signal ?? null;
      if (init?.signal?.aborted) {
        const err = new Error("aborted");
        err.name = "AbortError";
        throw err;
      }
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    };

    await assert.rejects(
      () => api("/api/incidents", { signal: ctrl.signal }),
      (err) => err?.name === "AbortError"
    );
    assert.ok(seenCallerSignal instanceof AbortSignal);
    assert.equal(seenCallerSignal.aborted, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("v0.4.2 Web UI hardening: sensitive state wipe, SSE 401/429 + 400ms debounce + events, and GraphView guards", () => {
  const appSrc = [
    "src/App.tsx",
    "src/hooks/useVigilData.ts",
    "src/hooks/useVigilSSE.ts",
    "src/components/LoginScreen.tsx",
    "src/components/AppTopbar.tsx",
    "src/components/AppModals.tsx",
  ]
    .map((p) => fs.readFileSync(path.join(webDir, p), "utf8"))
    .join("\n");
  const graphSrc = [
    "src/views/GraphView.tsx",
    "src/views/graph/graphTypes.ts",
    "src/views/graph/GraphNodes.tsx",
    "src/views/graph/GraphInspector.tsx",
    "src/views/graph/graphLayout.ts",
  ]
    .map((p) => fs.readFileSync(path.join(webDir, p), "utf8"))
    .join("\n");

  // 1. Sensitive state cleared on logout, 401, and closing/regenerating Add Node modal.
  assert.match(appSrc, /const clearSensitiveState = useCallback\(/);
  for (const resetCall of [
    "setNewNodeCmd(\"\")",
    "setIncidents([])",
    "setNodes([])",
    "setVulns([])",
    "setOverview(null)",
  ]) {
    assert.ok(appSrc.includes(resetCall), `App.tsx must call ${resetCall} when clearing sensitive state`);
  }
  assert.match(appSrc, /const handleLogout = async[\s\S]*?clearSensitiveState\(\);/);
  assert.match(appSrc, /err\.status === 401[\s\S]*?clearSensitiveState\(\);/);

  // Add Node modal onClose + onSubmit both clear newNodeCmd.
  const modalIdx = appSrc.indexOf("{/* Add Node Modal */}");
  assert.ok(modalIdx >= 0, "Add Node Modal section missing");
  const modalSection = appSrc.slice(modalIdx, modalIdx + 1200);
  const clearCmdMatches = modalSection.match(/setNewNodeCmd\(""\)/g) || [];
  assert.ok(
    clearCmdMatches.length >= 2,
    `Add Node Modal must clear newNodeCmd on BOTH close and before regenerate (found ${clearCmdMatches.length})`
  );

  // 2. SSE handles 401, 429, 400ms debounce, and killswitch/deploy_phase/audit/config_updated/mayday.
  assert.match(appSrc, /SSE_REFRESH_DEBOUNCE_MS\s*=\s*400/);
  assert.match(appSrc, /resp\.status === 401/);
  assert.match(appSrc, /resp\.status === 429/);
  for (const ev of ["killswitch", "deploy_phase", "audit", "config_updated", "mayday"]) {
    assert.ok(
      appSrc.includes(`type === "${ev}"`),
      `App.tsx SSE handler must handle "${ev}" events`
    );
  }

  // 3. GraphView null-guards localeCompare and never hardcodes "PostgreSQL 16" fallback.
  assert.equal(
    graphSrc.includes('|| "PostgreSQL 16"'),
    false,
    'GraphView.tsx must NOT hardcode "PostgreSQL 16" fallback when db_engine is SQLite/unset'
  );
  assert.match(
    graphSrc,
    /String\(a\.sv\?\.name \|\| ""\)\.localeCompare\(String\(b\.sv\?\.name \|\| ""\)\)/,
    "GraphView.tsx attentionBands sort must null-guard sv.name before localeCompare"
  );
});
