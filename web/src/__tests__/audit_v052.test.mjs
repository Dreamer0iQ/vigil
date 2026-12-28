import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  AI_MODE_OPTIONS,
  canPatchVuln,
  extractBooleanSSEField,
  extractStringSSEField,
  humanizeIncidentTitle,
  isIncidentResolutionDisabled,
  isIncidentResolvable,
  normalizeAIMode,
  SSE_EVENTS,
} from "../api.ts";
import { hasNodeCloudBinding, providerConfigSignature } from "../utils/v052.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "../..");

test("v0.5.2: SSE_EVENTS includes autonomy_updated and ai_mode_updated with extract helpers", () => {
  assert.equal(SSE_EVENTS.includes("autonomy_updated"), true);
  assert.equal(SSE_EVENTS.includes("ai_mode_updated"), true);
  assert.equal(extractBooleanSSEField({ autonomous_mode: true }, "autonomous_mode"), true);
  assert.equal(extractBooleanSSEField({ payload: { autonomous_mode: false } }, "autonomous_mode"), false);
  assert.equal(extractBooleanSSEField({ paused: true }, "autonomous_mode"), null);
  assert.equal(extractBooleanSSEField(null, "autonomous_mode"), null);
  assert.equal(extractStringSSEField({ ai_mode: "eco" }, "ai_mode"), "eco");
  assert.equal(extractStringSSEField({ payload: { ai_mode: "deep" } }, "ai_mode"), "deep");
  assert.equal(normalizeAIMode("ECO"), "eco");
  assert.equal(normalizeAIMode("unknown"), "balanced");
  assert.deepEqual(
    AI_MODE_OPTIONS.map((m) => m.value),
    ["eco", "balanced", "deep"]
  );
});

test("v0.5.2: App.tsx & ProvidersView.tsx expose Supervised/Autonomous toggle and Eco/Balanced/Deep AI Mode selector", () => {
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
  const provSrc = fs.readFileSync(path.join(webDir, "src/views/ProvidersView.tsx"), "utf8");
  assert.match(appSrc, /\/api\/autonomy/);
  assert.match(appSrc, /\/api\/ai-mode/);
  assert.match(appSrc, /Enable Autonomous Sentinel Mode/);
  assert.match(appSrc, /autonomy_updated/);
  assert.match(appSrc, /ai_mode_updated/);
  assert.match(appSrc, /autonomousMode \? "Autonomous" : "Supervised"/);
  assert.match(provSrc, /AI Coverage &amp; Depth Mode/);
  assert.match(provSrc, /Protected Security Core/);
});

test("v0.5.2: humanizeIncidentTitle & empty-action threat_hunt resolvability guard", () => {
  assert.equal(
    humanizeIncidentTitle({
      source: "intrusion",
      title: "MAYDAY: /etc/vigil accessed (/etc/vigil/config.yaml) by PID 187337 (python3)",
      evidence: '{"access":"read"}',
    }),
    "Vigil config accessed by python3"
  );
  assert.equal(
    humanizeIncidentTitle({
      source: "intrusion",
      title: "MAYDAY: /var/lib/vigil/keys accessed (/var/lib/vigil/keys/node.key) by PID 99 (cat)",
      evidence: '{"access":"read"}',
    }),
    "Private key accessed by cat"
  );
  assert.equal(
    humanizeIncidentTitle({
      source: "threat_hunt",
      node_id: "hub-de-1",
      title: "Threat Hunt: hub-de-1",
      verdict: "misconfig",
      summary: "Issues are hygiene: 5 unmanaged root python listeners...",
    }),
    "Host hardening findings (hub-de-1)"
  );
  assert.equal(
    humanizeIncidentTitle({
      source: "threat_hunt",
      node_id: "hub-de-1",
      title: "Threat Hunt: hub-de-1",
      verdict: "misconfig",
      summary: "Docker socket permissions too broad.",
    }),
    "Security hygiene report (hub-de-1)"
  );
  assert.equal(
    isIncidentResolvable({
      status: "open",
      source: "threat_hunt",
      can_resolve: true,
      recommended_action: "resolve",
      planned_actions: [],
    }),
    false
  );
  assert.equal(
    isIncidentResolutionDisabled("open", "inc-hunt", new Set(), {
      source: "threat_hunt",
      can_resolve: true,
      recommended_action: "resolve",
      planned_actions: [],
    }),
    true
  );
  assert.equal(
    isIncidentResolvable({
      status: "open",
      source: "threat_hunt",
      can_resolve: true,
      recommended_action: "resolve",
      planned_actions: [{ tool: "systemd_action", op: "restart", target: "nginx" }],
    }),
    true
  );
});

test("v0.5.2: Safe Fix / Patch modal, helpers, and API wiring exist across Web UI", () => {
  assert.equal(canPatchVuln({ status: "open" }), true);
  assert.equal(canPatchVuln({ status: "fixed" }), false);
  assert.equal(canPatchVuln({ status: "quarantined" }), false);

  const dataSrc = fs.readFileSync(path.join(webDir, "src/hooks/useVigilData.ts"), "utf8");
  const tablesSrc = fs.readFileSync(path.join(webDir, "src/views/vulns/VulnTables.tsx"), "utf8");
  const modalSrc = fs.readFileSync(path.join(webDir, "src/views/vulns/VulnPatchModal.tsx"), "utf8");
  const viewSrc = fs.readFileSync(path.join(webDir, "src/views/VulnsView.tsx"), "utf8");

  assert.match(dataSrc, /\/patch-plan/);
  assert.match(dataSrc, /\/patch`/);
  assert.match(tablesSrc, /Fix \/ Patch/);
  assert.match(tablesSrc, /onRequestPackagePatch/);
  assert.match(modalSrc, /Apply Patch/);
  assert.match(modalSrc, /Dry-run simulation output/);
  assert.match(modalSrc, /applyError/);
  assert.match(modalSrc, /title="Patch failed"/);
  assert.match(viewSrc, /setPatchApplyError\(/);
  assert.match(viewSrc, /applyError=\{patchApplyError\}/);
});

test("v0.5.2: audit UX regressions (NodesView cloud binding, ProvidersView dirty/rollback, GraphView SSE/inspected, CronView, clearSensitiveState)", () => {
  assert.equal(hasNodeCloudBinding(null), false);
  assert.equal(hasNodeCloudBinding({}), false);
  assert.equal(hasNodeCloudBinding({ cloud_provider: "none", cloud_instance_id: "123" }), false);
  assert.equal(hasNodeCloudBinding({ cloud_provider: "hetzner", cloud_instance_id: "" }), false);
  assert.equal(hasNodeCloudBinding({ cloud_provider: "hetzner", cloud_instance_id: "55555" }), true);
  assert.equal(hasNodeCloudBinding({ cloud_provider: "webhook", cloud_instance_id: "" }), true);

  const provBase = {
    preset: "deepseek",
    base_url: "https://api.deepseek.com/v1",
    model: "deepseek-chat",
    ai_mode: "balanced",
    has_api_key: true,
    api_key_masked: "sk-••••",
    daily_budget_usd: 2.0,
    today_spend_usd: 0.12,
    calls_today: 5,
    cache_hit_pct: 42.1,
  };
  assert.equal(
    providerConfigSignature(provBase),
    providerConfigSignature({ ...provBase, today_spend_usd: 0.99, calls_today: 50, cache_hit_pct: 91.0 })
  );
  assert.notEqual(
    providerConfigSignature(provBase),
    providerConfigSignature({ ...provBase, model: "deepseek-reasoner" })
  );

  const dataSrc = fs.readFileSync(path.join(webDir, "src/hooks/useVigilData.ts"), "utf8");
  const provSrc = fs.readFileSync(path.join(webDir, "src/views/ProvidersView.tsx"), "utf8");
  const graphSrc = fs.readFileSync(path.join(webDir, "src/views/GraphView.tsx"), "utf8");
  const nodesSrc = fs.readFileSync(path.join(webDir, "src/views/NodesView.tsx"), "utf8");

  assert.match(nodesSrc, /disabled=\{!hasCloudBinding\}/);
  assert.match(provSrc, /isDirtyRef/);
  assert.match(provSrc, /ok === false/);
  assert.match(graphSrc, /hasLoadedData/);
  assert.match(graphSrc, /Refresh failed:/);
  assert.match(graphSrc, /inspectedRef/);
  assert.match(dataSrc, /ov\?\.cron_suspicious/);
  assert.match(dataSrc, /if \(tab === "cron"\)/);
  assert.match(dataSrc, /setAutonomousMode\(false\);\s*setAutonomyUpdating\(false\);\s*setAiMode\("balanced"\)/);
});
