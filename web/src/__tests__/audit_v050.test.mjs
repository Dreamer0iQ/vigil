import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  computeSSEBackoffMs,
  formatBulkVulnToast,
  groupIncidents,
  incidentGroupKey,
  runSequentialBulkAction,
  shouldBackoffAfterSSEProbe,
} from "../utils/v050.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "../..");
const repoDir = path.resolve(webDir, "..");

function readAppSources() {
  return [
    "src/App.tsx",
    "src/hooks/useVigilData.ts",
    "src/hooks/useVigilSSE.ts",
    "src/components/LoginScreen.tsx",
    "src/components/AppTopbar.tsx",
    "src/components/AppModals.tsx",
  ]
    .map((p) => fs.readFileSync(path.join(webDir, p), "utf8"))
    .join("\n");
}

test("v0.5.0 Audit #56: IncidentsView and App.tsx group strictly by fingerprint (never title)", () => {
  const incidentsSrc = fs.readFileSync(path.join(webDir, "src/views/IncidentsView.tsx"), "utf8");
  const appSrc = readAppSources();

  assert.equal(
    incidentsSrc.includes("${node}||${title}||${status}"),
    false,
    "IncidentsView must NOT collapse incidents by title"
  );
  assert.equal(
    appSrc.includes('${inc.node_id || "local"}||${inc.title || ""}||${inc.status || ""}'),
    false,
    "App.tsx incidentTabCount must NOT collapse incidents by title"
  );
  assert.match(incidentsSrc, /groupIncidents\(/, "IncidentsView must use fingerprint-only groupIncidents");
  assert.match(incidentsSrc, /count > 1 && row\.id/, "IncidentsView must display exact incident ID when count > 1");

  const rows = groupIncidents([
    { id: "a", node_id: "n1", title: "Same", status: "open", fingerprint: "fp1", updated_at: "2026-12-25T10:00:00Z" },
    { id: "b", node_id: "n1", title: "Same", status: "open", fingerprint: "fp2", updated_at: "2026-12-25T10:01:00Z" },
    { id: "c", node_id: "n1", title: "Same", status: "open", fingerprint: "", updated_at: "2026-12-25T10:02:00Z" },
    { id: "d", node_id: "n1", title: "Same", status: "open", fingerprint: "", updated_at: "2026-12-25T10:03:00Z" },
  ]);
  assert.equal(rows.length, 4);
  assert.equal(incidentGroupKey({ id: "c", node_id: "n1", title: "Same", status: "open", fingerprint: "" }), "id:c");
});

test("v0.5.0 Audit #23: bulk vuln quarantine/restore executes sequentially and surfaces partial failures + audit_warning", async () => {
  const appSrc = readAppSources();
  const bulkMatch = appSrc.match(/onBulkAction=\{async[\s\S]*?\n              \}\}/);
  assert.ok(bulkMatch, "onBulkAction handler missing in App.tsx");
  assert.equal(
    bulkMatch[0].includes("chunk.map"),
    false,
    "onBulkAction must NOT execute parallel Promise.all chunks"
  );
  assert.match(bulkMatch[0], /runSequentialBulkAction/, "onBulkAction must use runSequentialBulkAction");
  assert.match(appSrc, /audit_warning/, "App.tsx must surface backend audit_warning");

  let active = 0;
  let peak = 0;
  const res = await runSequentialBulkAction(["1", "2", "3"], async (id) => {
    active += 1;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 2));
    active -= 1;
    if (id === "2") throw new Error("boom");
    return id === "3" ? { audit_warning: "audit insert failed" } : {};
  });
  assert.equal(peak, 1);
  assert.equal(res.completed, 2);
  assert.equal(res.failed.length, 1);
  assert.deepEqual(res.auditWarnings, ["audit insert failed"]);
  const msg = formatBulkVulnToast("quarantine", res);
  assert.equal(msg.kind, "err");
  assert.match(msg.text, /2\/3/);
  assert.match(msg.text, /audit insert failed/);
});

test("v0.5.0 Audit #55: SSE resets openedOnce on error/reconnect so 429 exponential backoff still works", () => {
  const appSrc = readAppSources();
  const onErrorMatch = appSrc.match(/nextEs\.onerror = \(\) => \{[\s\S]*?\n      \};/);
  assert.ok(onErrorMatch, "nextEs.onerror handler missing in App.tsx");
  assert.match(onErrorMatch[0], /openedOnce = false;/, "nextEs.onerror must reset openedOnce = false");

  const schedMatch = appSrc.match(/const scheduleReconnect = \(delayMs: number\) => \{[\s\S]*?\n    \};/);
  assert.ok(schedMatch, "scheduleReconnect missing in App.tsx");
  assert.match(schedMatch[0], /openedOnce = false;/, "scheduleReconnect must reset openedOnce = false");

  assert.equal(shouldBackoffAfterSSEProbe({ openedOnce: false, consecutiveErrors: 2 }), true);
  assert.equal(shouldBackoffAfterSSEProbe({ openedOnce: true, consecutiveErrors: 5 }), false);
  assert.equal(computeSSEBackoffMs(2), 5000);
  assert.equal(computeSSEBackoffMs(4), 20000);
  assert.equal(computeSSEBackoffMs(6), 30000);
});

test("v0.5.0 Supply-Chain hardening: install.sh, release.yml, docker-compose.yml invariants", () => {
  const installSh = fs.readFileSync(path.join(repoDir, "scripts/install.sh"), "utf8");
  const releaseYml = fs.readFileSync(path.join(repoDir, ".github/workflows/release.yml"), "utf8");
  const composeYml = fs.readFileSync(path.join(repoDir, "docker-compose.yml"), "utf8");

  // install.sh
  assert.match(installSh, /REQUIRE_SIGNATURE="\$\{VIGIL_REQUIRE_SIGNATURE:-0\}"/);
  assert.match(installSh, /resolve_latest_tag\(\)/);
  assert.match(installSh, /RESOLVED_TAG="/);
  assert.match(installSh, /--certificate-identity-regexp "\^https:\/\/github\\\\\.com\/\$\{REPO_REGEX\}\/\\\\\.github\/workflows\/release\\\\\.yml@refs\/tags\/\$\{TAG_REGEX\}\$"/);
  assert.match(installSh, /--signer-workflow "\$\{REPO\}\/\.github\/workflows\/release\.yml"/);
  assert.match(installSh, /--source-ref "refs\/tags\/\$\{RESOLVED_TAG\}"/);
  assert.match(installSh, /does not match expected release tag/);
  assert.match(installSh, /tar -tvzf "\$\{_archive\}"/);
  assert.match(installSh, /VIGIL_EXPECTED_SHA256/);
  assert.match(installSh, /--expected-sha256/);
  assert.match(installSh, /▲ WARNING: cryptographic signature verification was skipped/);
  assert.equal(installSh.includes(".vigil.new.$$"), false, "install.sh must not use predictable PID-based staging filename");
  assert.match(installSh, /STAGED_BIN="\$\(run_install_cmd mktemp "\$\{INSTALL_DIR\}\/\.vigil\.new\.XXXXXX"\)"/);
  assert.match(installSh, /run_install_cmd chmod 0755 "\$\{STAGED_BIN\}"/);

  const fromSourceMatch = installSh.match(/if \[ "\$\{FROM_SOURCE\}" -eq 1 \]; then([\s\S]*?)\nelse\n/);
  assert.ok(fromSourceMatch, "install.sh missing --from-source branch");
  const fromSourceBlock = fromSourceMatch[1];
  const valIdx = fromSourceBlock.indexOf('is_valid_release_tag "${VIGIL_VERSION}"');
  const shaIdx = fromSourceBlock.indexOf('if [ -n "${VIGIL_COMMIT_SHA}" ]');
  const branchCloneIdx = fromSourceBlock.indexOf('git clone --depth 1 --branch "${VIGIL_VERSION}"');
  assert.ok(valIdx !== -1, "install.sh --from-source must validate VIGIL_VERSION with is_valid_release_tag");
  assert.ok(shaIdx !== -1 && valIdx < shaIdx, "install.sh --from-source must validate VIGIL_VERSION before VIGIL_COMMIT_SHA branch");
  assert.ok(branchCloneIdx !== -1 && valIdx < branchCloneIdx, "install.sh --from-source must validate VIGIL_VERSION before git clone --branch");

  // release.yml: every actions/checkout has persist-credentials: false
  const checkoutBlocks = releaseYml.match(/uses: actions\/checkout@[^\n]+\n(?:\s+with:\n\s+persist-credentials: false)?/g) || [];
  assert.ok(checkoutBlocks.length >= 3, `expected >= 3 actions/checkout blocks, got ${checkoutBlocks.length}`);
  for (const blk of checkoutBlocks) {
    assert.match(blk, /persist-credentials: false/, `checkout block missing persist-credentials: false:\n${blk}`);
  }

  // docker-compose.yml
  assert.match(composeYml, /pg_isready -U \\"\$\$POSTGRES_USER\\" -d \\"\$\$POSTGRES_DB\\"/);
  assert.equal(composeYml.includes("VIGIL_DATABASE_URL:"), false, "docker-compose.yml must use component DB env vars instead of raw URL interpolation");
  for (const k of [
    "VIGIL_DATABASE_HOST:",
    "VIGIL_DATABASE_PORT:",
    "VIGIL_DATABASE_USER:",
    "VIGIL_DATABASE_PASSWORD:",
    "VIGIL_DATABASE_NAME:",
    "VIGIL_DATABASE_SSLMODE:",
  ]) {
    assert.ok(composeYml.includes(k), `docker-compose.yml missing ${k}`);
  }
  assert.match(composeYml, /image: ghcr\.io\/dreamer0iq\/vigil:\$\{VIGIL_VERSION:-v0\.5\.4\}\$\{VIGIL_IMAGE_DIGEST:-\}/);
});
