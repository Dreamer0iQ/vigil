package hub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/store"
)

func TestNodeClientRefusesInsecureWSByDefault(t *testing.T) {
	for _, rawURL := range []string{"ws://127.0.0.1:8443/ws", "http://127.0.0.1:8443"} {
		_, err := NewNodeClient(ClientConfig{
			HubURL: rawURL,
			NodeID: "node-insecure",
		})
		if err == nil {
			t.Fatalf("expected NewNodeClient(%q) to fail closed when AllowInsecureWS is false", rawURL)
		}
		if !strings.Contains(err.Error(), "hub.allow_insecure_ws") {
			t.Fatalf("expected error mentioning hub.allow_insecure_ws for %q, got: %v", rawURL, err)
		}
	}

	// Explicit AllowInsecureWS: true permits plaintext ws://.
	c, err := NewNodeClient(ClientConfig{
		HubURL:          "ws://127.0.0.1:8443/ws",
		NodeID:          "node-insecure-ok",
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatalf("expected NewNodeClient with AllowInsecureWS=true to succeed, got: %v", err)
	}
	if c == nil {
		t.Fatal("expected non-nil NodeClient")
	}

	// wss:// and https:// are always accepted with AllowInsecureWS: false.
	for _, secureURL := range []string{"wss://hub.example.com:8443/ws", "https://hub.example.com:8443"} {
		if _, err := NewNodeClient(ClientConfig{
			HubURL: secureURL,
			NodeID: "node-secure",
		}); err != nil {
			t.Fatalf("expected NewNodeClient(%q) to succeed by default, got: %v", secureURL, err)
		}
	}
}

func TestAutoTLSLeafRotationHotReloadAndRogueCARejection(t *testing.T) {
	ctx := context.Background()

	// 1. Start Hub with live hot-reloading CA-backed NewAutoTLSServerConfig.
	hubTLSDir := t.TempDir()
	tlsCfg, caFP, certPath, err := NewAutoTLSServerConfig(hubTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("NewAutoTLSServerConfig: %v", err)
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected MinVersion >= TLS 1.2, got %d", tlsCfg.MinVersion)
	}
	initialLeafFP, err := CertSHA256Fingerprint(certPath)
	if err != nil {
		t.Fatalf("CertSHA256Fingerprint(leaf): %v", err)
	}
	if initialLeafFP == caFP {
		t.Fatalf("expected distinct leaf and CA fingerprints, both were %s", caFP)
	}

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 5 * time.Second,
		WatchdogInterval: time.Hour,
		CommandTimeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	startTLSServer := func(handler http.Handler, cfg *tls.Config) (string, func()) {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("listen: %v", lErr)
		}
		httpSrv := &http.Server{
			Handler:   handler,
			TLSConfig: cfg,
		}
		go func() {
			_ = httpSrv.ServeTLS(ln, "", "")
		}()
		return "https://" + ln.Addr().String(), func() {
			_ = httpSrv.Close()
			_ = ln.Close()
		}
	}

	hubURL, closeHub := startTLSServer(srv.Handler(), tlsCfg)
	defer closeHub()

	// 2. TOFU-enroll a node: verify it pins the 10-year CA fingerprint (NOT the leaf!).
	nodeKeyDir := t.TempDir()
	nodeKeyPath := filepath.Join(nodeKeyDir, "node.key")
	tok, err := srv.CreateJoinToken("rot-node")
	if err != nil {
		t.Fatal(err)
	}
	_, nodePriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	enrollClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubURL,
		NodeID:            "rot-node",
		NodeName:          "rot-node",
		JoinToken:         tok,
		PrivateKey:        nodePriv,
		KeyPath:           nodeKeyPath,
		AllowTOFU:         true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(enroll): %v", err)
	}
	c1Ctx, c1Cancel := context.WithCancel(ctx)
	c1Done := make(chan struct{})
	go func() {
		defer close(c1Done)
		_ = enrollClient.Run(c1Ctx)
	}()
	waitForCondition(t, 5*time.Second, enrollClient.Connected, "TOFU client connected")
	c1Cancel()
	<-c1Done

	if got := enrollClient.PinnedTLSCertFP(); got != caFP {
		t.Fatalf("expected TOFU to pin 10-year CA fp %s, got %s (leaf=%s)", caFP, got, initialLeafFP)
	}

	// 3. Simulate Day-336 leaf rotation: replace tls.crt/tls.key with an expiring (<30d) leaf
	// so GetCertificate automatically rotates to a brand-new leaf signed by the SAME 10-year CA!
	expPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expTmpl := x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     time.Now().UTC().Add(5 * 24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	expDER, err := x509.CreateCertificate(rand.Reader, &expTmpl, &expTmpl, &expPriv.PublicKey, expPriv)
	if err != nil {
		t.Fatal(err)
	}
	expKeyDER, _ := x509.MarshalPKCS8PrivateKey(expPriv)
	keyPath := filepath.Join(hubTLSDir, "tls.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: expKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	// Reconnect node WITHOUT re-pinning -> GetCertificate hot-rotates the leaf under the same CA,
	// and the already-pinned node reconnects seamlessly!
	reconnClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubURL,
		NodeID:            "rot-node",
		NodeName:          "rot-node",
		PrivateKey:        nodePriv,
		KeyPath:           nodeKeyPath,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(reconn): %v", err)
	}
	c2Ctx, c2Cancel := context.WithCancel(ctx)
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		_ = reconnClient.Run(c2Ctx)
	}()
	waitForCondition(t, 5*time.Second, reconnClient.Connected, "reconnected seamlessly after leaf rotation under same CA")
	c2Cancel()
	<-c2Done

	rotatedLeafFP, err := CertSHA256Fingerprint(certPath)
	if err != nil {
		t.Fatalf("CertSHA256Fingerprint(rotated leaf): %v", err)
	}
	if rotatedLeafFP == initialLeafFP {
		t.Fatalf("expected leaf cert to have rotated to a new cert, still got %s", rotatedLeafFP)
	}
	caFPAfter, err := CertSHA256Fingerprint(filepath.Join(hubTLSDir, "ca.crt"))
	if err != nil || caFPAfter != caFP {
		t.Fatalf("expected 10-year CA unchanged after leaf rotation: got (%q, %v), want %q", caFPAfter, err, caFP)
	}

	// 4. MITM server with a rogue CA signing a leaf MUST be rejected!
	rogueDir := t.TempDir()
	rogueCfg, rogueCAFP, _, err := NewAutoTLSServerConfig(rogueDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if rogueCAFP == caFP {
		t.Fatal("rogue CA unexpectedly matched legitimate CA")
	}
	rogueSrv, err := NewServer(ServerConfig{WatchdogInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer rogueSrv.Close()
	rogueURL, closeRogue := startTLSServer(rogueSrv.Handler(), rogueCfg)
	defer closeRogue()

	mitmClient, err := NewNodeClient(ClientConfig{
		HubURL:            rogueURL,
		NodeID:            "rot-node",
		NodeName:          "rot-node",
		PrivateKey:        nodePriv,
		KeyPath:           nodeKeyPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	mCtx, mCancel := context.WithTimeout(ctx, 3*time.Second)
	err = mitmClient.runOnce(mCtx)
	mCancel()
	if err == nil || !strings.Contains(err.Error(), "hub TLS certificate fingerprint mismatch") {
		t.Fatalf("expected rogue CA MITM to be rejected with fingerprint mismatch, got: %v", err)
	}

	// 5. Sneaky MITM: replays legitimate Hub's ca.crt alongside a rogue leaf signed by rogue CA -> MUST be rejected!
	legitCAPEM, err := os.ReadFile(filepath.Join(hubTLSDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	rogueLeafPEM, err := os.ReadFile(filepath.Join(rogueDir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	rogueKeyPEM, err := os.ReadFile(filepath.Join(rogueDir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	// First PEM block of rogueDir/tls.crt is the rogue leaf.
	blk, _ := pem.Decode(rogueLeafPEM)
	if blk == nil {
		t.Fatal("failed to decode rogue leaf PEM")
	}
	forgedChain := append(pem.EncodeToMemory(blk), legitCAPEM...)
	forgedPair, err := tls.X509KeyPair(forgedChain, rogueKeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair(forgedChain): %v", err)
	}
	forgedTS := httptest.NewUnstartedServer(rogueSrv.Handler())
	forgedTS.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{forgedPair}}
	forgedTS.StartTLS()
	defer forgedTS.Close()

	forgedClient, err := NewNodeClient(ClientConfig{
		HubURL:            forgedTS.URL,
		NodeID:            "rot-node",
		NodeName:          "rot-node",
		PrivateKey:        nodePriv,
		KeyPath:           nodeKeyPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	fCtx, fCancel := context.WithTimeout(ctx, 3*time.Second)
	err = forgedClient.runOnce(fCtx)
	fCancel()
	if err == nil || !strings.Contains(err.Error(), "hub TLS certificate fingerprint mismatch") {
		t.Fatalf("expected forged-chain MITM (rogue leaf + replayed hub CA) to be rejected, got: %v", err)
	}

	// 6. WebPKI / system-roots verification: when hub_tls_fp is empty and server cert chains
	// to system roots, JoinToken enrollment succeeds WITHOUT persisting a leaf pin!
	webPKIPool := x509.NewCertPool()
	if !webPKIPool.AppendCertsFromPEM(legitCAPEM) {
		t.Fatal("failed to build WebPKI test root pool")
	}
	webPKIKeyDir := t.TempDir()
	webPKIKeyPath := filepath.Join(webPKIKeyDir, "node.key")
	tokWeb, err := srv.CreateJoinToken("webpki-node")
	if err != nil {
		t.Fatal(err)
	}
	_, webPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	webClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubURL,
		NodeID:            "webpki-node",
		NodeName:          "webpki-node",
		JoinToken:         tokWeb,
		PrivateKey:        webPriv,
		KeyPath:           webPKIKeyPath,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	webClient.systemRoots = webPKIPool
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan struct{})
	go func() {
		defer close(wDone)
		_ = webClient.Run(wCtx)
	}()
	waitForCondition(t, 5*time.Second, webClient.Connected, "WebPKI client connected")
	wCancel()
	<-wDone

	if fp := webClient.PinnedTLSCertFP(); fp != "" {
		t.Fatalf("expected WebPKI client NOT to persist TLS pin, got %q", fp)
	}
	if _, statErr := os.Stat(filepath.Join(webPKIKeyDir, "hub_tls_fp")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no hub_tls_fp file for WebPKI cert, statErr=%v", statErr)
	}

	// 7. NewStaticTLSServerConfig hot-reloads custom cert/key when files change on disk.
	staticDir := t.TempDir()
	staticCert := filepath.Join(staticDir, "fullchain.pem")
	staticKey := filepath.Join(staticDir, "privkey.pem")
	dir1 := t.TempDir()
	c1Path, k1Path, _, err := EnsureAutoTLS(dir1, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	bCert1, _ := os.ReadFile(c1Path)
	bKey1, _ := os.ReadFile(k1Path)
	_ = os.WriteFile(staticCert, bCert1, 0o644)
	_ = os.WriteFile(staticKey, bKey1, 0o600)

	staticCfg, err := NewStaticTLSServerConfig(staticCert, staticKey)
	if err != nil {
		t.Fatalf("NewStaticTLSServerConfig: %v", err)
	}
	got1, err := staticCfg.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate(1): %v", err)
	}
	fpStatic1 := CertSHA256FromDER(got1.Certificate[0])

	dir2 := t.TempDir()
	c2Path, k2Path, _, err := EnsureAutoTLS(dir2, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	bCert2, _ := os.ReadFile(c2Path)
	bKey2, _ := os.ReadFile(k2Path)
	_ = os.WriteFile(staticCert, bCert2, 0o644)
	_ = os.WriteFile(staticKey, bKey2, 0o600)
	bump := time.Now().Add(3 * time.Second)
	_ = os.Chtimes(staticCert, bump, bump)
	_ = os.Chtimes(staticKey, bump, bump)

	got2, err := staticCfg.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate(2): %v", err)
	}
	fpStatic2 := CertSHA256FromDER(got2.Certificate[0])
	if fpStatic2 == fpStatic1 {
		t.Fatalf("expected NewStaticTLSServerConfig to hot-reload updated cert on mtime change, still got %s", fpStatic1)
	}
}

func TestActionRevertedSyncAndCrossNodeRejection(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 5 * time.Second,
		WatchdogInterval: time.Hour,
		CommandTimeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Seed mirrored ActionRecords for node-a and node-b in Hub store.
	now := time.Now().UTC()
	for _, rec := range []*core.ActionRecord{
		{ID: "act-a-1", NodeID: "node-a", ActionType: "firewall_action", Target: "203.0.113.10", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-a-2", NodeID: "node-a", ActionType: "firewall_action", Target: "203.0.113.11", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-a-bad", NodeID: "node-a", ActionType: "firewall_action", Target: "203.0.113.12", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-b-1", NodeID: "node-b", ActionType: "firewall_action", Target: "203.0.113.20", Status: core.ActionStatusApplied, CreatedAt: now},
	} {
		if err := st.SaveAction(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	tokA, err := srv.CreateJoinToken("node-a")
	if err != nil {
		t.Fatal(err)
	}
	_, privA, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "node-a",
		NodeName:          "node-a",
		JoinToken:         tokA,
		PrivateKey:        privA,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	cCtx, cCancel := context.WithCancel(ctx)
	cDone := make(chan struct{})
	go func() {
		defer close(cDone)
		_ = clientA.Run(cCtx)
	}()
	defer func() {
		cCancel()
		<-cDone
	}()
	waitForCondition(t, 5*time.Second, clientA.Connected, "node-a connected")

	// 1. Valid auto_reverted sync for node-a's own action.
	if err := clientA.EmitActionReverted(ctx, "act-a-1", core.ActionStatusAutoReverted, "deadman_timeout"); err != nil {
		t.Fatalf("EmitActionReverted(act-a-1): %v", err)
	}
	// 2. Valid "reverted" status sync for node-a's own action.
	if err := clientA.EmitActionReverted(ctx, "act-a-2", "reverted", "manual_revert"); err != nil {
		t.Fatalf("EmitActionReverted(act-a-2): %v", err)
	}
	// 3. Disallowed status ("confirmed") MUST be ignored.
	if err := clientA.EmitActionReverted(ctx, "act-a-bad", core.ActionStatusConfirmed, "spoof"); err != nil {
		t.Fatalf("EmitActionReverted(act-a-bad): %v", err)
	}
	// 4. Cross-node spoof targeting node-b's action MUST be rejected.
	if err := clientA.EmitActionReverted(ctx, "act-b-1", core.ActionStatusAutoReverted, "cross_node_spoof"); err != nil {
		t.Fatalf("EmitActionReverted(act-b-1): %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool { return clientA.AckedSeq() >= 4 }, "all 4 action_reverted events acked")

	a1, _ := st.GetAction(ctx, "act-a-1")
	if a1.Status != core.ActionStatusAutoReverted {
		t.Fatalf("act-a-1 status = %q, want %q", a1.Status, core.ActionStatusAutoReverted)
	}
	a2, _ := st.GetAction(ctx, "act-a-2")
	if a2.Status != "reverted" {
		t.Fatalf("act-a-2 status = %q, want reverted", a2.Status)
	}
	aBad, _ := st.GetAction(ctx, "act-a-bad")
	if aBad.Status != core.ActionStatusApplied {
		t.Fatalf("act-a-bad status = %q, want applied (disallowed status must be ignored)", aBad.Status)
	}
	b1, _ := st.GetAction(ctx, "act-b-1")
	if b1.Status != core.ActionStatusApplied {
		t.Fatalf("act-b-1 status = %q, want applied (cross-node action_reverted MUST be rejected)", b1.Status)
	}
}

type batchVulnTrackingStore struct {
	*store.MemoryStore
	mu             sync.Mutex
	batchCalls     int
	batchVulnCount int
	singleCalls    int
	sawDeadline    bool
}

func (b *batchVulnTrackingStore) UpsertVulnsBatch(ctx context.Context, vulns []core.VulnFinding) error {
	b.mu.Lock()
	b.batchCalls++
	b.batchVulnCount += len(vulns)
	_, hasDeadline := ctx.Deadline()
	if hasDeadline {
		b.sawDeadline = true
	}
	b.mu.Unlock()
	for i := range vulns {
		if err := b.MemoryStore.UpsertVuln(ctx, &vulns[i]); err != nil {
			return err
		}
	}
	return nil
}

func (b *batchVulnTrackingStore) SyncNodeVulns(ctx context.Context, nodeID string, findings []core.VulnFinding, complete bool) (int64, error) {
	b.mu.Lock()
	b.batchCalls++
	b.batchVulnCount += len(findings)
	_, hasDeadline := ctx.Deadline()
	if hasDeadline {
		b.sawDeadline = true
	}
	b.mu.Unlock()
	return b.MemoryStore.SyncNodeVulns(ctx, nodeID, findings, complete)
}

func (b *batchVulnTrackingStore) UpsertVuln(ctx context.Context, v *core.VulnFinding) error {
	b.mu.Lock()
	b.singleCalls++
	b.mu.Unlock()
	return b.MemoryStore.UpsertVuln(ctx, v)
}

func TestNodeTelemetryUsesUpsertVulnsBatchAndBoundedContext(t *testing.T) {
	ctx := context.Background()
	st := &batchVulnTrackingStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 5 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, err := srv.CreateJoinToken("batch-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "batch-node",
		NodeName:          "batch-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	cCtx, cCancel := context.WithCancel(ctx)
	cDone := make(chan struct{})
	go func() {
		defer close(cDone)
		_ = client.Run(cCtx)
	}()
	defer func() {
		cCancel()
		<-cDone
	}()
	waitForCondition(t, 5*time.Second, client.Connected, "batch-node connected")

	vulns := []core.VulnFinding{
		{ID: "v1", Pkg: "openssl", Version: "3.0", CVE: "CVE-2026-0001", CVSS: 8.8},
		{ID: "v2", Pkg: "curl", Version: "8.0", CVE: "CVE-2026-0002", CVSS: 6.5},
		{ID: "v3", Pkg: "glibc", Version: "2.39", CVE: "CVE-2026-0003", CVSS: 9.8},
	}
	if err := client.SendTelemetry(ctx, nil, nil, vulns); err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.batchCalls == 1 && st.batchVulnCount == 3
	}, "SyncNodeVulns/UpsertVulnsBatch called once with 3 vulns")

	st.mu.Lock()
	single := st.singleCalls
	deadline := st.sawDeadline
	st.mu.Unlock()
	if single != 0 {
		t.Fatalf("expected 0 individual UpsertVuln calls when batch/sync store is implemented, got %d", single)
	}
	if !deadline {
		t.Fatal("expected bounded dbCtx deadline on SyncNodeVulns/UpsertVulnsBatch")
	}
}

func TestProbeNodeExternalBlocksCloudMetadataSSRF(t *testing.T) {
	ctx := context.Background()
	srv, err := NewServer(ServerConfig{
		ProbeTimeout:     2 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	blockedTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"tcp://169.254.169.254:80",
		"169.254.169.254:80",
		"http://[fe80::1]/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://0.0.0.0:80/",
		"http://127.0.0.1:80/",
		"http://[::1]:80/",
		"tcp://127.0.0.2:8080",
	}
	for _, target := range blockedTargets {
		res, err := srv.ProbeNodeExternal(ctx, target)
		if err == nil || res.Reachable {
			t.Fatalf("expected ProbeNodeExternal(%q) to be blocked by netguard SSRF guard, got res=%+v err=%v", target, res, err)
		}
		if !strings.Contains(err.Error(), "egress IP blocked by netguard") {
			t.Fatalf("expected netguard blocked error for %q, got: %v", target, err)
		}
	}

	// Loopback 127.0.0.1 is blocked by default to prevent probing local hub services (e.g. Postgres/dashboard).
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	res, err := srv.ProbeNodeExternal(ctx, okSrv.URL)
	if err == nil || res.Reachable || !strings.Contains(err.Error(), "egress IP blocked by netguard") {
		t.Fatalf("expected loopback probe %s to be blocked by netguard, got res=%+v err=%v", okSrv.URL, res, err)
	}
}
