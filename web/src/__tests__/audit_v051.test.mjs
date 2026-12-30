import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ACTION_LABEL_MAP,
  canConfirmAction,
  canQuarantineVuln,
  canUndoAction,
  NON_REVERSIBLE_ACTION_TYPES,
  SSE_EVENTS,
} from "../api.ts";
import { buildUrlHash, parseUrlHash } from "../routes.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "../..");

test("v0.5.1 B9: canUndoAction and canConfirmAction reject confirmed, expired, and non-reversible actions", () => {
  const now = Date.UTC(2026, 11, 26, 12, 0, 0);
  const futureUndo = new Date(now + 3600_000).toISOString();
  const futureDeadman = new Date(now + 600_000).toISOString();
  const pastUndo = new Date(now - 60_000).toISOString();
  const pastDeadman = new Date(now - 60_000).toISOString();

  // Reversible applied action within windows -> both undoable and confirmable.
  assert.equal(
    canUndoAction(
      {
        status: "applied",
        action_type: "firewall_action",
        undo_expires_at: futureUndo,
      },
      now
    ),
    true
  );
  assert.equal(
    canConfirmAction(
      {
        status: "applied",
        action_type: "firewall_action",
        deadman_expires_at: futureDeadman,
      },
      now
    ),
    true
  );

  // Confirmed, reverted, expired, missing expiry -> rejected.
  assert.equal(
    canUndoAction({ status: "confirmed", action_type: "firewall_action", undo_expires_at: futureUndo }, now),
    false
  );
  assert.equal(
    canConfirmAction({ status: "confirmed", action_type: "firewall_action", deadman_expires_at: futureDeadman }, now),
    false
  );
  assert.equal(
    canUndoAction({ status: "applied", action_type: "firewall_action", undo_expires_at: pastUndo }, now),
    false
  );
  assert.equal(
    canConfirmAction({ status: "applied", action_type: "firewall_action", deadman_expires_at: pastDeadman }, now),
    false
  );
  assert.equal(canUndoAction({ status: "applied", action_type: "firewall_action" }, now), false);
  assert.equal(canConfirmAction({ status: "applied", action_type: "firewall_action" }, now), false);

  // Server explicit false flag overrides everything.
  assert.equal(
    canUndoAction(
      { status: "applied", action_type: "firewall_action", undo_expires_at: futureUndo, can_undo: false },
      now
    ),
    false
  );
  assert.equal(
    canConfirmAction(
      { status: "applied", action_type: "firewall_action", deadman_expires_at: futureDeadman, can_confirm: false },
      now
    ),
    false
  );

  // cloud_firewall_lock IS undoable for 24h when backed by an unlock snapshot,
  // and fails closed without undo_expires_at or when can_undo=false.
  assert.equal(NON_REVERSIBLE_ACTION_TYPES.has("cloud_firewall_lock"), false);
  assert.equal(
    canUndoAction({ status: "applied", action_type: "cloud_firewall_lock", undo_expires_at: futureUndo }, now),
    true
  );
  assert.equal(
    canUndoAction({ status: "applied", action_type: "cloud_firewall_lock" }, now),
    false
  );
  assert.equal(
    canUndoAction({ status: "applied", action_type: "cloud_firewall_lock", undo_expires_at: futureUndo, can_undo: false }, now),
    false
  );

  // Non-reversible actions must NEVER be undoable.
  for (const actType of [
    "systemd_restart",
    "docker_restart",
    "patch_package",
    "clean_cache",
    "kill_process",
    "vuln_quarantine",
    "vuln_restore",
    "node_repin",
    "node_unquarantine",
    "node_set_cloud",
    "cloud_snapshot",
    "cloud_power_off",
    "cloud_suspend",
    "cloud_snap_off",
    "autonomy_toggle",
    "ai_mode_change",
  ]) {
    assert.equal(NON_REVERSIBLE_ACTION_TYPES.has(actType), true, `${actType} must be non-reversible`);
    assert.equal(
      canUndoAction({ status: "applied", action_type: actType, undo_expires_at: futureUndo }, now),
      false,
      `${actType} must not pass canUndoAction`
    );
  }
});

test("v0.5.1 B7/B8: #cron route helper, action labels/SSE, and service-required Vulns quarantine guard", () => {
  assert.deepEqual(parseUrlHash("#cron"), {
    tab: "cron",
    nodeId: null,
    settingsTab: "providers",
    incidentId: null,
  });
  assert.equal(buildUrlHash("cron"), "#cron");
  assert.equal(ACTION_LABEL_MAP.node_unquarantine, "Unquarantine node");
  assert.equal(ACTION_LABEL_MAP.node_set_cloud, "Update cloud binding");
  assert.equal(ACTION_LABEL_MAP.disk_hygiene, "Disk hygiene");
  assert.equal(SSE_EVENTS.includes("disk_hygiene"), true);

  assert.equal(canQuarantineVuln({ service: "" }), false);
  assert.equal(canQuarantineVuln({ service: "   " }), false);
  assert.equal(canQuarantineVuln({ service: "nginx.service" }), true);
  assert.equal(canQuarantineVuln({ service: "system" }), true);
});

test("v0.5.1 Web UI source contracts for B7..B15 fixes", () => {
  const readGroup = (...relPaths) =>
    relPaths.map((p) => fs.readFileSync(path.join(webDir, p), "utf8")).join("\n");
  const appSrc = readGroup(
    "src/App.tsx",
    "src/hooks/useVigilData.ts",
    "src/hooks/useVigilSSE.ts",
    "src/components/LoginScreen.tsx",
    "src/components/AppTopbar.tsx",
    "src/components/AppModals.tsx"
  );
  const incidentsSrc = fs.readFileSync(path.join(webDir, "src/views/IncidentsView.tsx"), "utf8");
  const nodesSrc = fs.readFileSync(path.join(webDir, "src/views/NodesView.tsx"), "utf8");
  const vulnsSrc = readGroup(
    "src/views/VulnsView.tsx",
    "src/views/vulns/vulnHelpers.ts",
    "src/views/vulns/VulnQuarantineModal.tsx",
    "src/views/vulns/VulnTables.tsx"
  );
  const auditSrc = fs.readFileSync(path.join(webDir, "src/views/AuditView.tsx"), "utf8");
  const providersSrc = fs.readFileSync(path.join(webDir, "src/views/ProvidersView.tsx"), "utf8");
  const graphSrc = readGroup(
    "src/views/GraphView.tsx",
    "src/views/graph/graphTypes.ts",
    "src/views/graph/GraphNodes.tsx",
    "src/views/graph/GraphInspector.tsx",
    "src/views/graph/graphLayout.ts"
  );
  const cronSrc = fs.readFileSync(path.join(webDir, "src/views/CronView.tsx"), "utf8");

  // B15-5: boot auth session probe avoids 429 trap.
  assert.match(appSrc, /api<[^>]*>\("\/api\/session"\)/);
  assert.match(appSrc, /setAuthed\(false\)/);

  // B7: missing endpoints wired in Web UI + solo Re-pin guard.
  assert.match(appSrc, /api\("\/api\/cron"\)/);
  assert.match(appSrc, /\/api\/incidents\/\$\{encodeURIComponent\([^)]+\)\}\/analyze/);
  assert.match(appSrc, /\/api\/nodes\/\$\{encodeURIComponent\([^)]+\)\}\/unquarantine/);
  assert.match(appSrc, /\/api\/nodes\/\$\{encodeURIComponent\([^)]+\)\}\/cloud/);
  assert.match(appSrc, /method:\s*"PUT"/);
  assert.match(nodesSrc, /isHub && onRepinNode/);
  assert.match(nodesSrc, /Unquarantine node/);
  assert.match(nodesSrc, /Edit cloud binding/);
  assert.match(incidentsSrc, /Analyze \(LLM\)/);
  assert.match(cronSrc, /aria-label="Filter scheduled jobs"/);

  // B8: VulnsView never promises empty-service quarantine.
  assert.equal(vulnsSrc.includes("without stopping any service"), false);
  assert.match(vulnsSrc, /canQuarantineVuln\(/);

  // B9: AuditView uses live ticker + canUndoAction/canConfirmAction.
  assert.match(auditSrc, /canConfirmAction\(a,\s*nowMs\)/);
  assert.match(auditSrc, /canUndoAction\(a,\s*nowMs\)/);
  assert.match(auditSrc, /setInterval\(/);

  // B10: ProvidersView supports clear_*_api_key and clears inputs only on ok === true.
  for (const keyFlag of ["clear_api_key", "clear_tier2_api_key", "clear_fallback_api_key"]) {
    assert.ok(providersSrc.includes(keyFlag), `ProvidersView missing ${keyFlag}`);
  }
  assert.match(providersSrc, /const ok = await onSave\(payload\);\s*if \(ok\)/);

  // B11: Error + Retry surfaces on Incidents, Vulns, Cron, Nodes, Audit, Graph.
  for (const [name, src] of [
    ["IncidentsView.tsx", incidentsSrc],
    ["VulnsView.tsx", vulnsSrc],
    ["CronView.tsx", cronSrc],
    ["NodesView.tsx", nodesSrc],
    ["AuditView.tsx", auditSrc],
    ["GraphView.tsx", graphSrc],
  ]) {
    assert.match(src, /role="alert"/, `${name} must render error alert`);
    assert.match(src, />Retry<\/Button>|>\s*Retry\s*<\/Button>/, `${name} must offer Retry button`);
  }

  // B15-3: SSE refreshes open incident drawer.
  assert.match(appSrc, /drawerOpenRef\.current && activeIncidentIdRef\.current/);
  assert.match(appSrc, /openIncidentRef\.current\(activeIncidentIdRef\.current,\s*false\)/);

  // Honest resolve feedback when backend keeps status="open".
  assert.match(appSrc, /notifyResolveOutcome/);
  assert.match(appSrc, /Still open:/);

  // B15-4: GraphView clears inspected on node switch, preserves pan/zoom across SSE length changes, checks undo expiry.
  assert.match(graphSrc, /useEffect\(\(\) => \{\s*setInspected\(null\);\s*\},\s*\[selectedNodeId\]\)/);
  assert.equal(graphSrc.includes('trigger={`${selectedNodeId || "hub"}:${filter}:${rfNodes.length}`}'), false);
  assert.match(graphSrc, /undo_expires_at/);
});

test("actions reversibility & label contract: web/src/api.ts stays synced with internal/core/actions_meta.go", () => {
  const metaPath = path.resolve(webDir, "../internal/core/actions_meta.go");
  const metaSrc = fs.readFileSync(metaPath, "utf8");
  const blockMatch = metaSrc.match(/var\s+canonicalActionDescriptors\s*=\s*\[\]ActionDescriptor\{([\s\S]*?)\n\}/);
  assert.ok(blockMatch, "canonicalActionDescriptors slice must exist in internal/core/actions_meta.go");

  const entryRe = /\{Name:\s*"([^"]+)"[^}]*Reversible:\s*(true|false)[^}]*\}/g;
  const goDescriptors = [];
  let m;
  while ((m = entryRe.exec(blockMatch[1])) !== null) {
    goDescriptors.push({ name: m[1], reversible: m[2] === "true" });
  }
  assert.ok(
    goDescriptors.length >= 30,
    `expected >= 30 canonical descriptors parsed from actions_meta.go, got ${goDescriptors.length}`
  );

  const goNonReversible = new Set(goDescriptors.filter((d) => !d.reversible).map((d) => d.name));
  const goReversible = new Set(goDescriptors.filter((d) => d.reversible).map((d) => d.name));

  // Bidirectional set equality between Go actions_meta.go and TS NON_REVERSIBLE_ACTION_TYPES.
  for (const name of goNonReversible) {
    assert.equal(
      NON_REVERSIBLE_ACTION_TYPES.has(name),
      true,
      `NON_REVERSIBLE_ACTION_TYPES in web/src/api.ts missing Go non-reversible action ${name}`
    );
    assert.equal(
      canUndoAction({ status: "applied", action_type: name, undo_expires_at: "2099-01-01T00:00:00Z" }, 0),
      false,
      `canUndoAction must reject Go non-reversible action ${name}`
    );
  }
  for (const name of NON_REVERSIBLE_ACTION_TYPES) {
    assert.equal(
      goNonReversible.has(name),
      true,
      `NON_REVERSIBLE_ACTION_TYPES in web/src/api.ts has ${name} which is not marked Reversible:false in actions_meta.go`
    );
  }
  for (const name of goReversible) {
    assert.equal(
      NON_REVERSIBLE_ACTION_TYPES.has(name),
      false,
      `Reversible Go action ${name} must not appear in NON_REVERSIBLE_ACTION_TYPES`
    );
  }
  for (const { name } of goDescriptors) {
    assert.equal(
      Object.hasOwn(ACTION_LABEL_MAP, name) && ACTION_LABEL_MAP[name].trim().length > 0,
      true,
      `ACTION_LABEL_MAP in web/src/api.ts must define a label for canonical Go action ${name}`
    );
  }
});
