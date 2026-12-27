import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  AI_MODE_OPTIONS,
  extractBooleanSSEField,
  extractStringSSEField,
  normalizeAIMode,
  SSE_EVENTS,
} from "../api.ts";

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
  const appSrc = fs.readFileSync(path.join(webDir, "src/App.tsx"), "utf8");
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
