import test from "node:test";
import assert from "node:assert/strict";

import {
  computeSSEBackoffMs,
  formatBulkVulnToast,
  groupIncidents,
  incidentGroupKey,
  runSequentialBulkAction,
  shouldBackoffAfterSSEProbe,
} from "./v050.ts";

test("incidentGroupKey & groupIncidents NEVER collapse distinct fingerprints or empty fingerprints by title", () => {
  const incidents = [
    {
      id: "inc-1",
      node_id: "hub-de-1",
      title: "Suspicious process detected",
      status: "open",
      fingerprint: "proc:hub-de-1:fp-aaa",
      updated_at: "2026-12-25T10:00:00Z",
    },
    {
      id: "inc-2",
      node_id: "hub-de-1",
      title: "Suspicious process detected",
      status: "open",
      fingerprint: "proc:hub-de-1:fp-bbb",
      updated_at: "2026-12-25T10:01:00Z",
    },
    {
      id: "inc-3",
      node_id: "hub-de-1",
      title: "Suspicious process detected",
      status: "open",
      fingerprint: "",
      updated_at: "2026-12-25T10:02:00Z",
    },
    {
      id: "inc-4",
      node_id: "hub-de-1",
      title: "Suspicious process detected",
      status: "open",
      fingerprint: "   ",
      updated_at: "2026-12-25T10:03:00Z",
    },
  ];

  const grouped = groupIncidents(incidents);
  assert.equal(grouped.length, 4, "distinct fingerprints and empty fingerprints must remain separate rows");
  assert.equal(incidentGroupKey(incidents[0]), "hub-de-1||proc:hub-de-1:fp-aaa||open");
  assert.equal(incidentGroupKey(incidents[1]), "hub-de-1||proc:hub-de-1:fp-bbb||open");
  assert.equal(incidentGroupKey(incidents[2]), "id:inc-3");
  assert.equal(incidentGroupKey(incidents[3]), "id:inc-4");
});

test("groupIncidents collapses only matching non-empty fingerprint+node+status and tracks latest + ids", () => {
  const incidents = [
    {
      id: "inc-old",
      node_id: "edge-1",
      title: "SSH brute force",
      status: "resolved",
      fingerprint: "ssh_brute:edge-1:1.2.3.4",
      updated_at: "2026-12-25T08:00:00Z",
    },
    {
      id: "inc-new",
      node_id: "edge-1",
      title: "SSH brute force (repeat)",
      status: "resolved",
      fingerprint: "ssh_brute:edge-1:1.2.3.4",
      updated_at: "2026-12-25T09:00:00Z",
    },
    {
      id: "inc-open",
      node_id: "edge-1",
      title: "SSH brute force",
      status: "open",
      fingerprint: "ssh_brute:edge-1:1.2.3.4",
      updated_at: "2026-12-25T10:00:00Z",
    },
  ];

  const grouped = groupIncidents(incidents);
  assert.equal(grouped.length, 2);
  assert.equal(grouped[0].latest.id, "inc-open");
  assert.equal(grouped[0].count, 1);
  assert.equal(grouped[1].latest.id, "inc-new");
  assert.equal(grouped[1].count, 2);
  assert.deepEqual(grouped[1].ids, ["inc-old", "inc-new"]);
});

test("runSequentialBulkAction runs strictly 1 at a time and surfaces partial failures + audit_warning", async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  const order: string[] = [];

  const res = await runSequentialBulkAction(["v-1", "v-2", "v-3", "v-4"], async (id) => {
    inFlight += 1;
    maxInFlight = Math.max(maxInFlight, inFlight);
    order.push(id);
    await new Promise((resolve) => setTimeout(resolve, 5));
    inFlight -= 1;
    if (id === "v-2") {
      throw Object.assign(new Error("unit locked"), { status: 500 });
    }
    if (id === "v-3") {
      return { id, status: "quarantined", audit_warning: "audit log write failed: disk full" };
    }
    return { id, status: "quarantined" };
  });

  assert.equal(maxInFlight, 1, "bulk vuln actions must NEVER run concurrently");
  assert.deepEqual(order, ["v-1", "v-2", "v-3", "v-4"]);
  assert.equal(res.total, 4);
  assert.equal(res.completed, 3);
  assert.equal(res.failed.length, 1);
  assert.equal(res.failed[0].id, "v-2");
  assert.deepEqual(res.auditWarnings, ["audit log write failed: disk full"]);
  assert.equal(res.authError, null);

  const toast = formatBulkVulnToast("quarantine", res);
  assert.equal(toast.kind, "err");
  assert.match(toast.text, /3\/4 findings/);
  assert.match(toast.text, /1 failed \(unit locked\)/);
  assert.match(toast.text, /audit warning: audit log write failed: disk full/);
});

test("runSequentialBulkAction aborts immediately on 401 without issuing further requests", async () => {
  const seen: string[] = [];
  const res = await runSequentialBulkAction(["v-1", "v-2", "v-3"], async (id) => {
    seen.push(id);
    if (id === "v-1") {
      throw Object.assign(new Error("Unauthorized"), { status: 401 });
    }
    return { id };
  });

  assert.deepEqual(seen, ["v-1"]);
  assert.ok(res.authError);
  assert.equal(res.completed, 0);
  assert.equal(res.failed.length, 0);
});

test("formatBulkVulnToast surfaces audit_warning even when all updates succeed", () => {
  const toast = formatBulkVulnToast("restore", {
    total: 2,
    completed: 2,
    failed: [],
    auditWarnings: ["audit store unavailable"],
    authError: null,
  });
  assert.equal(toast.kind, "err");
  assert.match(toast.text, /Updated 2 findings \(audit warning: audit store unavailable\)/);
});

test("SSE reconnect backoff engages after earlier successful open once openedOnce resets", () => {
  // Simulate initial live open -> subsequent drop -> repeated 429 failures.
  const state = { openedOnce: false, consecutiveErrors: 0 };

  // Stream opens once
  state.openedOnce = true;
  state.consecutiveErrors = 0;
  assert.equal(shouldBackoffAfterSSEProbe(state, false), false);

  // First error resets openedOnce = false (as App.tsx onerror now does)
  state.openedOnce = false;
  state.consecutiveErrors += 1;
  assert.equal(shouldBackoffAfterSSEProbe(state, false), false);
  assert.equal(shouldBackoffAfterSSEProbe(state, true), true);

  // Second consecutive error engages exponential backoff even though stream had opened earlier
  state.openedOnce = false;
  state.consecutiveErrors += 1;
  assert.equal(shouldBackoffAfterSSEProbe(state, false), true);
  assert.equal(computeSSEBackoffMs(2), 5000);
  assert.equal(computeSSEBackoffMs(3), 10000);
  assert.equal(computeSSEBackoffMs(4), 20000);
  assert.equal(computeSSEBackoffMs(5), 30000);
  assert.equal(computeSSEBackoffMs(10), 30000);
});
