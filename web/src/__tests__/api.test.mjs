import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  fmtBytes,
  fmtUSD,
  handleKeyboardActivate,
  humanizeActionLabel,
  isIncidentResolutionDisabled,
  sevColor,
  SSE_EVENTS,
} from "../api.ts";
import { buildUrlHash, formatTabCount, parseUrlHash } from "../routes.ts";
import { VIGIL_WCAG_TOKENS } from "../tokens.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "../..");
const staticDir = path.resolve(webDir, "../internal/web/static");

function hexToRgb(hex) {
  const clean = hex.replace(/^#/, "");
  const n = Number.parseInt(clean, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function relativeLuminance(hex) {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fg, bg) {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

test("humanizeActionLabel formats known actions and preserves acronyms", () => {
  assert.equal(humanizeActionLabel("block_ip"), "Block IP");
  assert.equal(humanizeActionLabel("freeze_process"), "Freeze process");
  assert.equal(humanizeActionLabel("node_repin"), "Re-pin node binary");
  assert.equal(humanizeActionLabel("cloud_snap_off"), "Cloud snapshot & power off");
  assert.equal(humanizeActionLabel("rotate_tls_cert"), "Rotate TLS cert");
  assert.equal(humanizeActionLabel("verify_ssh_pid"), "Verify SSH PID");
  assert.equal(humanizeActionLabel(""), "Policy action");
  assert.equal(humanizeActionLabel(undefined), "Policy action");
  assert.equal(humanizeActionLabel("constructor"), "Constructor");
  assert.equal(humanizeActionLabel("toString"), "Tostring");
  assert.equal(humanizeActionLabel("__proto__"), "Proto");
  assert.equal(typeof humanizeActionLabel("valueOf"), "string");
});

test("formatting and severity helpers return deterministic values", () => {
  assert.equal(fmtBytes(0), "0 B");
  assert.equal(fmtBytes(1024), "1 KB");
  assert.equal(fmtBytes(1024 * 1024 * 2.5), "2.5 MB");
  assert.equal(fmtUSD(0), "$0.00");
  assert.equal(fmtUSD(0.0025), "$0.0025");
  assert.equal(fmtUSD(1.5), "$1.50");
  assert.equal(sevColor("critical"), "red");
  assert.equal(sevColor("tampered"), "red");
  assert.equal(sevColor("online"), "green");
  assert.equal(sevColor("unknown"), "gray");
});

test("hash route helpers parse and build all tabs and deep links", () => {
  assert.deepEqual(parseUrlHash(""), {
    tab: "overview",
    nodeId: null,
    settingsTab: "providers",
    incidentId: null,
  });
  assert.deepEqual(parseUrlHash("#graph/prod-eu-1"), {
    tab: "graph",
    nodeId: "prod-eu-1",
    settingsTab: "providers",
    incidentId: null,
  });
  assert.deepEqual(parseUrlHash("#/incidents/inc%2F42"), {
    tab: "incidents",
    nodeId: null,
    settingsTab: "providers",
    incidentId: "inc/42",
  });
  assert.deepEqual(parseUrlHash("#settings/audit"), {
    tab: "settings",
    nodeId: null,
    settingsTab: "audit",
    incidentId: null,
  });
  assert.deepEqual(parseUrlHash("#settings/invalid"), {
    tab: "settings",
    nodeId: null,
    settingsTab: "providers",
    incidentId: null,
  });
  assert.deepEqual(parseUrlHash("#unknown"), {
    tab: "overview",
    nodeId: null,
    settingsTab: "providers",
    incidentId: null,
  });

  assert.equal(buildUrlHash("graph", { nodeId: "edge 01" }), "#graph/edge%2001");
  assert.equal(buildUrlHash("incidents", { incidentId: "inc-9" }), "#incidents/inc-9");
  assert.equal(buildUrlHash("settings", { settingsTab: "trace" }), "#settings/trace");
  assert.equal(buildUrlHash("bogus"), "#overview");
  assert.equal(formatTabCount(7), "7");
  assert.equal(formatTabCount(100), "99+");
});

test("handleKeyboardActivate activates on Enter/Space and respects selfOnly", () => {
  let calls = 0;
  let prevented = 0;
  const target = {};
  const otherTarget = {};

  const okEnter = handleKeyboardActivate(
    { key: "Enter", target, currentTarget: target, preventDefault: () => { prevented++; } },
    () => { calls++; }
  );
  assert.equal(okEnter, true);
  assert.equal(calls, 1);
  assert.equal(prevented, 1);

  const okSpace = handleKeyboardActivate(
    { key: " ", target, currentTarget: target, preventDefault: () => { prevented++; } },
    () => { calls++; }
  );
  assert.equal(okSpace, true);
  assert.equal(calls, 2);
  assert.equal(prevented, 2);

  // Nested button inside a clickable table row should not trigger row activation when selfOnly=true.
  const skippedNested = handleKeyboardActivate(
    { key: "Enter", target: otherTarget, currentTarget: target, preventDefault: () => { prevented++; } },
    () => { calls++; },
    { selfOnly: true }
  );
  assert.equal(skippedNested, false);
  assert.equal(calls, 2);

  const skippedTab = handleKeyboardActivate(
    { key: "Tab", target, currentTarget: target, preventDefault: () => { prevented++; } },
    () => { calls++; }
  );
  assert.equal(skippedTab, false);
  assert.equal(calls, 2);
});

test("WCAG 2.1 AA contrast tokens stay >= 4.5:1 and match styles.css", () => {
  const css = fs.readFileSync(path.join(webDir, "src/styles.css"), "utf8");

  for (const mode of ["light", "dark"]) {
    const t = VIGIL_WCAG_TOKENS[mode];
    for (const bg of [t.canvas, t.surface]) {
      for (const fgKey of ["text", "dimmed", "ok", "warn", "crit", "info"]) {
        const ratio = contrastRatio(t[fgKey], bg);
        assert.ok(
          ratio >= 4.5,
          `${mode} ${fgKey} (${t[fgKey]}) on ${bg} contrast ${ratio.toFixed(2)}:1 < 4.5:1`
        );
      }
    }
    assert.ok(css.includes(t.dimmed), `styles.css should define ${mode} dimmed token ${t.dimmed}`);
  }
});

function readWebFiles(...relPaths) {
  return relPaths.map((p) => fs.readFileSync(path.join(webDir, p), "utf8")).join("\n");
}

function readAppSources() {
  return readWebFiles(
    "src/App.tsx",
    "src/hooks/useVigilData.ts",
    "src/hooks/useVigilSSE.ts",
    "src/components/LoginScreen.tsx",
    "src/components/AppTopbar.tsx",
    "src/components/AppModals.tsx"
  );
}

function readGraphSources() {
  return readWebFiles(
    "src/views/GraphView.tsx",
    "src/views/graph/graphTypes.ts",
    "src/views/graph/GraphNodes.tsx",
    "src/views/graph/GraphInspector.tsx",
    "src/views/graph/graphLayout.ts"
  );
}

function readVulnsSources() {
  return readWebFiles(
    "src/views/VulnsView.tsx",
    "src/views/vulns/vulnHelpers.ts",
    "src/views/vulns/VulnQuarantineModal.tsx",
    "src/views/vulns/VulnTables.tsx"
  );
}

test("OverviewView, IncidentsView, VulnsView, GraphView have keyboard a11y, App lazy-loads GraphView, and ProvidersView exposes all 8 presets", () => {
  const overviewSrc = fs.readFileSync(path.join(webDir, "src/views/OverviewView.tsx"), "utf8");
  const incidentsSrc = fs.readFileSync(path.join(webDir, "src/views/IncidentsView.tsx"), "utf8");
  const vulnsSrc = readVulnsSources();
  const graphSrc = readGraphSources();
  const providersSrc = fs.readFileSync(path.join(webDir, "src/views/ProvidersView.tsx"), "utf8");
  const appSrc = readAppSources();
  const mainSrc = fs.readFileSync(path.join(webDir, "src/main.tsx"), "utf8");

  for (const [name, src] of [
    ["OverviewView.tsx", overviewSrc],
    ["IncidentsView.tsx", incidentsSrc],
    ["VulnsView.tsx", vulnsSrc],
    ["GraphView.tsx", graphSrc],
  ]) {
    assert.match(src, /role=.*"button"/, `${name} must set role="button"`);
    assert.match(src, /tabIndex=/, `${name} must set tabIndex`);
    assert.match(src, /onKeyDown=/, `${name} must set onKeyDown`);
  }

  assert.match(appSrc, /lazy\(\s*\(\)\s*=>\s*import\("\.\/views\/GraphView"\)\s*\)/);
  assert.match(appSrc, /<Suspense\b/);
  assert.match(appSrc, /role=\{toastMsg\.kind === "err" \? "alert" : "status"\}/, "App error toasts must declare role=\"alert\" and status toasts role=\"status\"");
  assert.match(appSrc, /aria-live=\{toastMsg\.kind === "err" \? "assertive" : "polite"\}/, "App error toasts must declare aria-live=\"assertive\" and status toasts aria-live=\"polite\"");
  assert.match(appSrc, /aria-label="Dismiss notification"/, "App toast must have a dismiss button");
  assert.equal((appSrc.match(/<form\b/g) || []).length >= 4, true, "Login, Ask, Add Node, and Add Trust Rule modals must use <form onSubmit>");
  assert.match(graphSrc, /component="button"\s+type="button"/, "GraphView breadcrumb Anchor must use component=\"button\" type=\"button\"");
  assert.equal(graphSrc.includes('muted: "#71717a"'), true, "GraphView TONE_HEX_DARK.muted must be >= 3.0:1 (#71717a)");
  const stylesSrc = fs.readFileSync(path.join(webDir, "src/styles.css"), "utf8");
  assert.equal(stylesSrc.includes(".vigil-flow-card:focus-visible"), true, "styles.css must define .vigil-flow-card:focus-visible outline");
  assert.equal(mainSrc.includes("@xyflow/react"), false, "main.tsx must not eagerly import @xyflow/react CSS or JS");
  assert.equal(graphSrc.includes("@xyflow/react/dist/style.css"), true, "GraphView.tsx must import @xyflow/react styles");

  for (const preset of ["openrouter", "deepseek", "opencode", "ollama", "vllm", "lmstudio", "local", "custom"]) {
    assert.ok(
      providersSrc.includes(`"${preset}"`),
      `ProvidersView.tsx must expose preset ${preset}`
    );
  }
});

test("embedded static build artifacts exist, lazily split xyflow/GraphView JS+CSS chunks, and have zero CDNs", () => {
  assert.ok(fs.existsSync(path.join(staticDir, "index.html")), "index.html missing");
  assert.ok(fs.existsSync(path.join(staticDir, "app.js")), "app.js missing");
  assert.ok(fs.existsSync(path.join(staticDir, "app.css")), "app.css missing");

  const files = fs.readdirSync(staticDir);
  const chunkFiles = files.filter((f) => f.startsWith("chunk-") && f.endsWith(".js"));
  const cssChunkFiles = files.filter((f) => f.startsWith("chunk-") && f.endsWith(".css"));
  assert.ok(
    chunkFiles.some((f) => f.includes("GraphView")),
    `expected lazy GraphView JS chunk in ${staticDir}, found: ${files.join(", ")}`
  );
  assert.ok(
    chunkFiles.some((f) => f.includes("xyflow")),
    `expected split xyflow JS chunk in ${staticDir}, found: ${files.join(", ")}`
  );
  assert.ok(
    cssChunkFiles.some((f) => f.includes("xyflow") || f.includes("GraphView")),
    `expected lazy xyflow/GraphView CSS chunk in ${staticDir}, found: ${files.join(", ")}`
  );

  const html = fs.readFileSync(path.join(staticDir, "index.html"), "utf8");
  const appJs = fs.readFileSync(path.join(staticDir, "app.js"), "utf8");
  const css = fs.readFileSync(path.join(staticDir, "app.css"), "utf8");

  assert.equal(
    html.includes("chunk-xyflow"),
    false,
    "index.html must NOT preload chunk-xyflow.js or chunk-xyflow.css eagerly"
  );
  assert.equal(
    html.includes("chunk-GraphView"),
    false,
    "index.html must NOT preload chunk-GraphView.js or chunk-GraphView.css eagerly"
  );
  assert.equal(
    css.includes(".react-flow"),
    false,
    "internal/web/static/app.css must contain ZERO .react-flow rules (CSS must be lazily split)"
  );
  assert.equal(
    /(?:^|[;\n])\s*import\b[^;\n]*chunk-xyflow/m.test(appJs),
    false,
    "app.js must NOT statically import chunk-xyflow.js"
  );

  assert.equal(/https?:\/\//i.test(html), false, "index.html must not contain external URLs");
  for (const cssFile of files.filter((f) => f.endsWith(".css"))) {
    const content = fs.readFileSync(path.join(staticDir, cssFile), "utf8");
    assert.equal(/https?:\/\//i.test(content), false, `${cssFile} must not contain external URLs`);
  }

  const cdnPattern = /unpkg\.com|jsdelivr\.net|cdnjs\.cloudflare\.com|fonts\.googleapis\.com|fonts\.gstatic\.com/i;
  for (const jsFile of files.filter((f) => f.endsWith(".js"))) {
    const content = fs.readFileSync(path.join(staticDir, jsFile), "utf8");
    assert.equal(cdnPattern.test(content), false, `${jsFile} must not reference external CDNs`);
  }
});

test("isIncidentResolutionDisabled blocks closed, resolving, and in-flight incidents", () => {
  for (const closed of ["resolved", "contained", "muted", "ignored", "false_positive", "resolving", "RESOLVED"]) {
    assert.equal(
      isIncidentResolutionDisabled(closed, "inc-1", new Set()),
      true,
      `status ${closed} must disable resolution actions`
    );
  }
  assert.equal(isIncidentResolutionDisabled("open", "inc-1", new Set()), false);
  assert.equal(isIncidentResolutionDisabled("open", "inc-1", new Set(["inc-1"])), true);
  assert.equal(isIncidentResolutionDisabled("open", "inc-2", new Set(["inc-1"])), false);
});

test("Round-9 UI polish: bootError recovery, node_updated SSE, incident guards, a11y labels, and ProvidersView form", () => {
  assert.equal(SSE_EVENTS.includes("node_updated"), true, "SSE_EVENTS must include node_updated");

  const appSrc = readAppSources();
  const incidentsSrc = fs.readFileSync(path.join(webDir, "src/views/IncidentsView.tsx"), "utf8");
  const vulnsSrc = readVulnsSources();
  const providersSrc = fs.readFileSync(path.join(webDir, "src/views/ProvidersView.tsx"), "utf8");

  assert.match(appSrc, /const \[bootError,\s*setBootError\]/, "App must track bootError state");
  assert.match(appSrc, /if \(bootError\)/, "App must render bootError recovery panel when authed === null");
  assert.match(appSrc, /type === "node_updated"/, "App SSE handler must refresh on node_updated");
  assert.match(appSrc, /<Textarea[\s\S]*?aria-label=/, "Ask modal Textarea must have aria-label");

  assert.match(incidentsSrc, /resolvingIds/, "IncidentsView must track resolvingIds");
  assert.match(incidentsSrc, /isIncidentResolutionDisabled/, "IncidentsView must guard closed/in-flight incidents");
  assert.match(incidentsSrc, /<TextInput[\s\S]*?aria-label="Filter incidents"/, "IncidentsView search input must have aria-label");

  assert.match(vulnsSrc, /<TextInput[\s\S]*?aria-label="Search vulnerabilities"/, "VulnsView search input must have aria-label");

  assert.match(providersSrc, /<form onSubmit=\{handleSubmit\}>/, "ProvidersView must wrap settings in <form onSubmit={handleSubmit}>");
  assert.match(providersSrc, /type="submit"/, "ProvidersView Save Changes button must use type=\"submit\"");
  assert.match(providersSrc, /type="button"/, "ProvidersView Test Connection button must use type=\"button\"");
});

test("Round-10 fixes: single-request unauthenticated boot probe, no handleLogin double-fetch, and TraceView Nodes filter", () => {
  const appSrc = readAppSources();
  const traceSrc = fs.readFileSync(path.join(webDir, "src/views/TraceView.tsx"), "utf8");

  // 1a. Unauthenticated loadOverview must probe ONLY /api/overview before fetching history/ports/services.
  const loadOverviewMatch = appSrc.match(/const loadOverview = useCallback\(async \(\) => \{[\s\S]*?\n  \}, \[[^\]]*\]\);/);
  assert.ok(loadOverviewMatch, "loadOverview callback must exist in App.tsx");
  const loadOverviewBody = loadOverviewMatch[0];
  assert.match(
    loadOverviewBody,
    /ov = await api\("\/api\/overview"\);\s*\[hist, ps, sv\] = await Promise\.all\(\[\s*api\("\/api\/metrics\/history\?limit=48"\),\s*api\("\/api\/ports"\),\s*api\("\/api\/services"\),\s*\]\);/,
    "unauthenticated loadOverview must await api('/api/overview') alone before requesting metrics/ports/services"
  );
  assert.match(
    loadOverviewBody,
    /skipNextOverviewEffectRef\.current = true;/,
    "authenticated initial boot must suppress duplicate immediate overview reload in tab effect"
  );

  // 1b. handleLogin must rely on setAuthed(true) transition instead of also calling loadOverview() directly.
  const handleLoginMatch = appSrc.match(/const handleLogin = async[\s\S]*?\n  \};/);
  assert.ok(handleLoginMatch, "handleLogin handler must exist in App.tsx");
  const handleLoginBody = handleLoginMatch[0];
  assert.match(handleLoginBody, /setAuthed\(true\);/, "handleLogin must setAuthed(true)");
  assert.equal(
    handleLoginBody.includes("loadOverview("),
    false,
    "handleLogin must NOT call loadOverview() directly alongside setAuthed(true) (avoids 8-request double-fetch)"
  );

  // 2. TraceView Nodes filter (filter === "heartbeat") must include node_updated and node_repinned.
  const nodesFilterMatch = traceSrc.match(/if \(filter === "heartbeat"\)[\s\S]*?return t === filter;/);
  assert.ok(nodesFilterMatch, "TraceView must define heartbeat/Nodes filter branch");
  const nodesFilterBlock = nodesFilterMatch[0];
  for (const evType of ["heartbeat", "node_online", "node_offline", "node_updated", "node_repinned"]) {
    assert.ok(
      nodesFilterBlock.includes(`"${evType}"`),
      `TraceView Nodes filter must include "${evType}"`
    );
  }
});


