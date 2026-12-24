package hub

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestR10WatchdogZonedIPv6AndUnifiedSSRFBlocklist(t *testing.T) {
	blockedAddrs := []string{
		"fe80::1%eth0",
		"fe80::1",
		"192.0.0.192",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
	}
	for _, raw := range blockedAddrs {
		addr := netip.MustParseAddr(raw)
		if reason, blocked := isBlockedEgressIP(addr); !blocked {
			t.Errorf("isBlockedEgressIP(%q) = false, want blocked", raw)
		} else if reason == "" {
			t.Errorf("isBlockedEgressIP(%q) returned empty reason", raw)
		}
	}

	ctx := context.Background()
	dialFn := safeEgressDialContext(nil)
	for _, hostPort := range []string{
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
	} {
		conn, err := dialFn(ctx, "tcp", hostPort)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "egress IP blocked by netguard") {
			t.Errorf("safeEgressDialContext(%q) = %v, want netguard blocked", hostPort, err)
		}
	}

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:        st,
		Bus:          bus.New(),
		ProbeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	for _, target := range []string{
		"http://[fe80::1%25eth0]/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/",
		"http://[64:ff9b:1::1]/",
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
		"http://127.0.0.1:9090/",
		"http://[::1]:9090/",
	} {
		res, probeErr := srv.ProbeNodeExternal(ctx, target)
		if probeErr == nil || !strings.Contains(probeErr.Error(), "egress IP blocked by netguard") {
			t.Errorf("ProbeNodeExternal(%q) err = %v (res=%+v), want netguard blocked", target, probeErr, res)
		}
	}
}

func TestSendTelemetryChunksLargeVulnsBelow2MiB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var mu sync.Mutex
	frames := 0
	receivedVulns := 0
	syncedCalls := 0
	syncedVulns := 0
	gotSnap := false
	gotMetrics := false

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnNodeTelemetry: func(_ context.Context, nodeID string, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) {
			if nodeID != "chunk-node" {
				return
			}
			mu.Lock()
			frames++
			if snap != nil {
				gotSnap = true
			}
			if metrics != nil {
				gotMetrics = true
			}
			receivedVulns += len(vulns)
			mu.Unlock()
		},
		OnNodeVulnsSynced: func(_ context.Context, nodeID string, vulns []core.VulnFinding) {
			if nodeID != "chunk-node" {
				return
			}
			mu.Lock()
			syncedCalls++
			syncedVulns = len(vulns)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, _ := srv.CreateJoinToken("chunk-node")
	_, priv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "chunk-node",
		NodeName:          "chunk-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		BinarySHA256:      strings.Repeat("8", 64),
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	waitForCondition(t, 3*time.Second, client.Connected, "chunk-node connected")

	// ~3.6 MiB of vulnerability JSON (240 findings x ~15 KiB summary each), well over maxWSMessageBytes (2 MiB).
	const totalVulns = 240
	longSummary := strings.Repeat("A", 15*1024)
	vulns := make([]core.VulnFinding, totalVulns)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for i := range vulns {
		vulns[i] = core.VulnFinding{
			ID:         fmt.Sprintf("vuln-chunk-%04d", i),
			CVE:        fmt.Sprintf("CVE-2026-%04d", i),
			CVSS:       7.5,
			Pkg:        "openssl",
			Version:    "3.0.1",
			Ecosystem:  "Debian",
			Summary:    longSummary,
			Status:     core.VulnStatusOpen,
			DetectedAt: now,
			UpdatedAt:  now,
		}
	}
	snap := &core.NodeSnapshot{
		Services:    []core.ServiceStatus{{Name: "nginx", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true}},
		CollectedAt: now,
	}
	metrics := &core.SurvivalMetrics{Timestamp: now, CPUPct: 12.5, DiskPct: 50.0, Status: core.SurvivalOK}

	if err := client.SendTelemetry(ctx, snap, metrics, vulns); err != nil {
		t.Fatalf("SendTelemetry(3.6 MiB vulns): %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedVulns == totalVulns && gotSnap && gotMetrics && syncedCalls >= 1
	}, "all chunked vulns + snapshot + metrics + unified sync callback received")

	if !client.Connected() {
		t.Fatal("expected NodeClient to stay connected without StatusMessageTooBig")
	}

	mu.Lock()
	gotFrames := frames
	gotSyncedCalls := syncedCalls
	gotSyncedVulns := syncedVulns
	mu.Unlock()
	if gotFrames < 4 {
		t.Fatalf("expected >= 4 chunked frames for ~3.6 MiB payload (1 MiB budget), got %d", gotFrames)
	}
	if gotSyncedCalls != 1 {
		t.Fatalf("expected OnNodeVulnsSynced called exactly once for multi-chunk batch, got %d", gotSyncedCalls)
	}
	if gotSyncedVulns != totalVulns {
		t.Fatalf("expected OnNodeVulnsSynced to deliver all %d findings unified, got %d", totalVulns, gotSyncedVulns)
	}

	stored, err := st.ListVulns(ctx, "chunk-node", "")
	if err != nil {
		t.Fatalf("ListVulns: %v", err)
	}
	if len(stored) != totalVulns {
		t.Fatalf("stored vulns = %d, want %d", len(stored), totalVulns)
	}

	runCancel()
	<-runDone
}
