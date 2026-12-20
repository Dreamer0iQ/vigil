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
		"http://[fe80::1%25eth0]/hook",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/hook",
		"http://[64:ff9b:1::1]/hook",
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
