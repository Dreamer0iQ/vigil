package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestR10WebhookZonedIPv6AndUnifiedSSRFBlocklist(t *testing.T) {
	blockedAddrs := []string{
		"fe80::1%eth0",
		"fe80::1",
		"192.0.0.192",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
	}
	for _, raw := range blockedAddrs {
		addr := netip.MustParseAddr(raw)
		if !isBlockedWebhookIP(addr) {
			t.Errorf("isBlockedWebhookIP(%q) = false, want true", raw)
		}
	}

	ctx := context.Background()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	for _, hostPort := range []string{
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
	} {
		conn, err := safeWebhookDialContext(ctx, dialer, "tcp", hostPort)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, errWebhookBlockedIP) {
			t.Errorf("safeWebhookDialContext(%q) = %v, want errWebhookBlockedIP", hostPort, err)
		}
	}

	for _, targetURL := range []string{
		"https://[fe80::1%25eth0]/hook",
		"https://192.0.0.192/opc/v2/instance/",
		"https://[64:ff9b::a9fe:a9fe]/hook",
		"https://[64:ff9b:1::1]/hook",
	} {
		n := NewAlertWebhookNotifier(targetURL, "")
		if n == nil {
			t.Fatalf("NewAlertWebhookNotifier(%q) returned nil", targetURL)
		}
		n.maxAttempts = 1
		err := n.NotifyText(ctx, "test alert")
		if !errors.Is(err, errWebhookBlockedIP) {
			t.Errorf("NotifyText(%q) = %v, want errWebhookBlockedIP", targetURL, err)
		}
	}
}

func TestR10ExtractTargetContainerStructuredJSONDoesNotFallThroughToProse(t *testing.T) {
	// Structured JSON evidence with prose in an unrelated field must NOT hijack
	// Tier-0 container targeting via reDockerContainerToken.
	inc := &core.Incident{
		ID:          "inc-r10-json-prose",
		NodeID:      "node-1",
		Source:      "logs",
		Fingerprint: "log_alert:node-1:app",
		Title:       "Alert mentioning docker container postgres in log prose",
		Evidence:    `{"detail": "docker container postgres", "message": "unrelated log line"}`,
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
	}
	if got := extractTargetContainer(inc); got != "" {
		t.Fatalf("extractTargetContainer(structured JSON with prose detail) = %q, want empty string", got)
	}

	// Verify Tier-0 action routing does NOT target "postgres" for container stop/restart.
	if req, _, err := BuildRemoteActionRequest(inc, core.ActionContain); err == nil {
		t.Fatalf("BuildRemoteActionRequest(ActionContain) unexpectedly succeeded with %+v", req)
	}
	if req, _, err := BuildRemoteActionRequest(inc, core.ActionResolve); err == nil {
		t.Fatalf("BuildRemoteActionRequest(ActionResolve) unexpectedly succeeded with %+v", req)
	}

	// Structured JSON with a real systemd unit and prose mentioning "docker container postgres"
	// must route to systemd_action for nginx.service rather than hijacking docker_action for postgres.
	incSystemdWithProse := &core.Incident{
		ID:          "inc-r10-systemd-prose",
		NodeID:      "node-1",
		Source:      "services",
		Fingerprint: "service_down:node-1:systemd:nginx.service",
		Title:       "nginx.service failed (note: docker container postgres)",
		Evidence:    `{"unit": "nginx.service", "detail": "docker container postgres"}`,
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
	}
	if got := extractTargetContainer(incSystemdWithProse); got != "" {
		t.Fatalf("extractTargetContainer(systemd JSON with prose) = %q, want empty string", got)
	}
	req, _, err := BuildRemoteActionRequest(incSystemdWithProse, core.ActionResolve)
	if err != nil {
		t.Fatalf("BuildRemoteActionRequest(systemd JSON with prose) err = %v", err)
	}
	if req.Action != "systemd_action" || req.Params["unit"] != "nginx.service" {
		t.Fatalf("BuildRemoteActionRequest(systemd JSON with prose) = %+v, want systemd_action for nginx.service", req)
	}

	// Positive cases still work:
	// 1. Structured JSON with explicit container key
	incExplicit := &core.Incident{
		ID:       "inc-r10-explicit",
		Source:   "docker",
		Evidence: `{"container": "api-worker", "detail": "docker container postgres"}`,
	}
	if got := extractTargetContainer(incExplicit); got != "api-worker" {
		t.Fatalf("extractTargetContainer(explicit JSON container) = %q, want %q", got, "api-worker")
	}

	// 2. Immutable fingerprint still works even when JSON lacks container key
	incFP := &core.Incident{
		ID:          "inc-r10-fp",
		Source:      "services",
		Fingerprint: "service_down:node-1:docker:web-app",
		Evidence:    `{"detail": "docker container postgres"}`,
	}
	if got := extractTargetContainer(incFP); got != "web-app" {
		t.Fatalf("extractTargetContainer(fingerprint) = %q, want %q", got, "web-app")
	}

	// 3. Non-JSON plain text evidence still uses regex fallback
	incPlain := &core.Incident{
		ID:       "inc-r10-plain",
		Source:   "docker",
		Evidence: "docker container redis-cache exited unexpectedly",
	}
	if got := extractTargetContainer(incPlain); got != "redis-cache" {
		t.Fatalf("extractTargetContainer(plain text) = %q, want %q", got, "redis-cache")
	}
}

func TestVulnSyncTrackerDedupRefreshAndRetry(t *testing.T) {
	base := time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC)
	v1 := core.VulnFinding{ID: "v-1", Pkg: "openssl", Version: "3.0.1", Status: core.VulnStatusOpen, CVSS: 8.2}
	v2 := core.VulnFinding{ID: "v-2", Pkg: "curl", Version: "7.81.0", Status: core.VulnStatusOpen, CVSS: 7.5}
	initial := []core.VulnFinding{v1, v2}

	var tracker vulnSyncTracker

	// 1. First tick selects all vulns.
	send, digest := tracker.selectVulns(initial, base)
	if len(send) != 2 || digest == "" {
		t.Fatalf("tick 1: got send=%d digest=%q, want 2 and non-empty", len(send), digest)
	}

	// 2. Simulate SendTelemetry error: markSent is NOT called, so next tick retries immediately.
	retrySend, retryDigest := tracker.selectVulns(initial, base.Add(30*time.Second))
	if len(retrySend) != 2 || retryDigest != digest {
		t.Fatalf("tick 2 (retry after error): got send=%d, want 2", len(retrySend))
	}

	// 3. Mark sent; unchanged vulns (even in different order) are omitted within 30m.
	tracker.markSent(retryDigest, base.Add(30*time.Second))
	if omit, _ := tracker.selectVulns([]core.VulnFinding{v2, v1}, base.Add(2*time.Minute)); len(omit) != 0 {
		t.Fatalf("tick 3 (unchanged reordered): got send=%d, want 0", len(omit))
	}

	// 4. Changed vuln list triggers immediate resend.
	v2Fixed := v2
	v2Fixed.Status = core.VulnStatusFixed
	changed := []core.VulnFinding{v1, v2Fixed}
	resend, changedDigest := tracker.selectVulns(changed, base.Add(3*time.Minute))
	if len(resend) != 2 || changedDigest == digest {
		t.Fatalf("tick 4 (changed): got send=%d digest=%q, want 2 and new digest", len(resend), changedDigest)
	}
	tracker.markSent(changedDigest, base.Add(3*time.Minute))

	// 5. Periodic 30m refresh resends unchanged vulns.
	refresh, _ := tracker.selectVulns(changed, base.Add(3*time.Minute+telemetryVulnsRefreshInterval))
	if len(refresh) != 2 {
		t.Fatalf("tick 5 (30m refresh): got send=%d, want 2", len(refresh))
	}
}
