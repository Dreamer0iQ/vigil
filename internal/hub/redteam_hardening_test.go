package hub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/store"
)

func TestVulnChunkCountOOMRejectedAndCrossNodeVulnIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("a", 64)
	tokA, _ := srv.CreateJoinToken("node-a")
	tokB, _ := srv.CreateJoinToken("node-b")
	_, privA, _ := GenerateKeyPair()
	_, privB, _ := GenerateKeyPair()

	// Seed a real open vulnerability on node-a.
	now := time.Now().UTC()
	if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{
			ID:         "node-a:CVE-2026-1111:openssl@3.0",
			NodeID:     "node-a",
			CVE:        "CVE-2026-1111",
			Pkg:        "openssl",
			Version:    "3.0",
			CVSS:       9.8,
			Status:     core.VulnStatusOpen,
			DetectedAt: now,
			UpdatedAt:  now,
		},
		{
			ID:         "node-a:CVE-2026-2222:curl@8.0",
			NodeID:     "node-a",
			CVE:        "CVE-2026-2222",
			Pkg:        "curl",
			Version:    "8.0",
			CVSS:       7.5,
			Status:     core.VulnStatusOpen,
			DetectedAt: now,
			UpdatedAt:  now,
		},
	}); err != nil {
		t.Fatalf("seed node-a vulns: %v", err)
	}

	// 1. Single-packet OOM attempt: VulnChunkCount = 2_000_000_000 must be rejected cleanly with bad_vuln_chunks.
	connB, nonceB := dialAndHello(t, ctx, wsURL, "node-b", tokB, privB, sha)
	defer connB.CloseNow()

	sendRawTelem := func(conn *websocket.Conn, nodeID, nonce string, priv []byte, tp TelemetryPayload) {
		t.Helper()
		raw, mErr := json.Marshal(tp)
		if mErr != nil {
			t.Fatalf("marshal tp: %v", mErr)
		}
		sig := SignBytes(priv, canonicalRawEnvelopeBytes(MsgNodeTelemetry, "", tp.NodeID, tp.SessionNonce, tp.TS, raw))
		env := marshalRawEnvelope(MsgNodeTelemetry, "", nodeID, nonce, tp.TS, raw, sig)
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("wsjson.Write telemetry: %v", err)
		}
	}

	sendRawTelem(connB, "node-b", nonceB, privB, TelemetryPayload{
		NodeID:         "node-b",
		SessionNonce:   nonceB,
		TS:             time.Now().UTC(),
		Vulns:          []core.VulnFinding{{CVE: "CVE-1", Pkg: "x", Version: "1"}},
		VulnChunkIndex: 0,
		VulnChunkCount: 2_000_000_000,
	})
	var errEnv Envelope
	if err := wsjson.Read(ctx, connB, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected bad_vuln_chunks MsgError, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "bad_vuln_chunks" {
		t.Fatalf("error code = %q, want bad_vuln_chunks", ep.Code)
	}

	// 2. Cross-node vulnerability overwrite attempt: node-b tries to overwrite node-a's finding with Status="fixed".
	sendRawTelem(connB, "node-b", nonceB, privB, TelemetryPayload{
		NodeID:       "node-b",
		SessionNonce: nonceB,
		TS:           time.Now().UTC(),
		Vulns: []core.VulnFinding{
			{
				ID:      "node-a:CVE-2026-1111:openssl@3.0",
				NodeID:  "node-a",
				CVE:     "CVE-2026-1111",
				Pkg:     "openssl",
				Version: "3.0",
				Status:  core.VulnStatusFixed,
			},
		},
		VulnsComplete: true,
	})

	waitForCondition(t, 3*time.Second, func() bool {
		v, err := st.GetVuln(ctx, "node-b:CVE-2026-1111:openssl@3.0")
		return err == nil && v.NodeID == "node-b" && v.Status == core.VulnStatusOpen
	}, "node-b finding rebuilt under node-b deterministic ID with open status")

	// node-a's finding MUST remain untouched and open!
	vA, err := st.GetVuln(ctx, "node-a:CVE-2026-1111:openssl@3.0")
	if err != nil || vA.NodeID != "node-a" || vA.Status != core.VulnStatusOpen {
		t.Fatalf("cross-node overwrite damaged node-a vuln: v=%+v err=%v", vA, err)
	}

	// 3. Partial scan (VulnsComplete=false) on node-a must NOT wipe existing open vulns;
	//    0-finding complete scan (VulnsComplete=true, empty slice) MUST reconcile all open vulns to fixed.
	clientA, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "node-a",
		NodeName:          "node-a",
		JoinToken:         tokA,
		PrivateKey:        privA,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(node-a): %v", err)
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
	waitForCondition(t, 3*time.Second, clientA.Connected, "node-a connected")

	// Partial scan reporting only CVE-2026-1111 with VulnsComplete=false must NOT mark CVE-2026-2222 fixed!
	if err := clientA.SendTelemetryWithVulnComplete(ctx, nil, nil, []core.VulnFinding{
		{CVE: "CVE-2026-1111", Pkg: "openssl", Version: "3.0", CVSS: 9.8},
	}, false); err != nil {
		t.Fatalf("SendTelemetryWithVulnComplete(partial): %v", err)
	}
	// Send a follow-up telemetry frame to confirm processing order.
	if err := clientA.SendTelemetry(ctx, &core.NodeSnapshot{NodeID: "node-a"}, nil, nil); err != nil {
		t.Fatalf("SendTelemetry(snapshot): %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		_, err := st.GetNodeSnapshot(ctx, "node-a")
		return err == nil
	}, "snapshot processed after partial scan")
	if v2, err := st.GetVuln(ctx, "node-a:CVE-2026-2222:curl@8.0"); err != nil || v2.Status != core.VulnStatusOpen {
		t.Fatalf("partial scan wiped CVE-2026-2222 to %+v (err=%v), want open", v2, err)
	}

	// Complete 0-finding scan (non-nil empty slice -> VulnsComplete=true) MUST reconcile all open vulns to fixed!
	if err := clientA.SendTelemetry(ctx, nil, nil, []core.VulnFinding{}); err != nil {
		t.Fatalf("SendTelemetry(0-finding complete): %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		v1, e1 := st.GetVuln(ctx, "node-a:CVE-2026-1111:openssl@3.0")
		v2, e2 := st.GetVuln(ctx, "node-a:CVE-2026-2222:curl@8.0")
		return e1 == nil && e2 == nil && v1.Status == core.VulnStatusFixed && v2.Status == core.VulnStatusFixed
	}, "0-finding complete scan reconciled all open vulns to fixed")
}

func TestTLSTOFUFailsClosedByDefaultAndChannelBindingBlocksActiveMITM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubTLSDir := t.TempDir()
	tlsCfg, realCAFP, _, err := NewAutoTLSServerConfig(hubTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("NewAutoTLSServerConfig: %v", err)
	}

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(), TLSConfig: tlsCfg}
	go func() { _ = httpSrv.ServeTLS(ln, "", "") }()
	defer func() {
		_ = httpSrv.Close()
		_ = ln.Close()
	}()
	realHubURL := "wss://" + ln.Addr().String() + "/ws"

	// 1. Default AllowTOFU=false MUST fail closed on self-signed cert even when JoinToken is set!
	tok1, _ := srv.CreateJoinToken("no-tofu-node")
	_, priv1, _ := GenerateKeyPair()
	noTofuClient, err := NewNodeClient(ClientConfig{
		HubURL:        realHubURL,
		NodeID:        "no-tofu-node",
		NodeName:      "no-tofu-node",
		JoinToken:     tok1,
		PrivateKey:    priv1,
		TLSCertFPPath: filepath.Join(t.TempDir(), "hub_tls_fp"),
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	if err := noTofuClient.runOnce(ctx); err == nil || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("expected x509 unknown authority without AllowTOFU, got: %v", err)
	}

	// 2. Active TLS MITM relay (rogue self-signed cert forwarding WS frames verbatim to real Hub):
	//    Even if client explicitly sets AllowTOFU=true, RFC 9266 ExportKeyingMaterial channel binding
	//    causes Hub to reject MsgHello (bad_signature) and Client to refuse pinning MITM's cert!
	mitmTLSDir := t.TempDir()
	mitmTLSCfg, _, _, err := NewAutoTLSServerConfig(mitmTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	mitmHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer down.CloseNow()

		// Connect upstream to the real Hub over TLS.
		upTransport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test MITM proxy dialing real Hub
		}
		defer upTransport.CloseIdleConnections()
		up, _, err := websocket.Dial(r.Context(), realHubURL, &websocket.DialOptions{
			HTTPClient: &http.Client{Transport: upTransport},
		})
		if err != nil {
			return
		}
		defer up.CloseNow()

		// Blindly relay WS frames bidirectionally between victim client and real Hub.
		errCh := make(chan error, 2)
		relay := func(dst, src *websocket.Conn) {
			for {
				typ, data, rErr := src.Read(r.Context())
				if rErr != nil {
					errCh <- rErr
					return
				}
				if wErr := dst.Write(r.Context(), typ, data); wErr != nil {
					errCh <- wErr
					return
				}
			}
		}
		go relay(down, up)
		go relay(up, down)
		<-errCh
	})
	mitmLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mitmSrv := &http.Server{Handler: mitmHandler, TLSConfig: mitmTLSCfg}
	go func() { _ = mitmSrv.ServeTLS(mitmLn, "", "") }()
	defer func() {
		_ = mitmSrv.Close()
		_ = mitmLn.Close()
	}()

	mitmFPPath := filepath.Join(t.TempDir(), "hub_tls_fp")
	mitmVictim, err := NewNodeClient(ClientConfig{
		HubURL:        "wss://" + mitmLn.Addr().String() + "/ws",
		NodeID:        "no-tofu-node",
		NodeName:      "no-tofu-node",
		JoinToken:     tok1,
		PrivateKey:    priv1,
		TLSCertFPPath: mitmFPPath,
		AllowTOFU:     true, // Even with AllowTOFU enabled, channel binding defeats active TLS MITM!
	})
	if err != nil {
		t.Fatal(err)
	}
	mitmErr := mitmVictim.runOnce(ctx)
	if mitmErr == nil || !strings.Contains(mitmErr.Error(), "bad_signature") {
		t.Fatalf("expected active TLS MITM relay rejected with bad_signature via channel binding, got: %v", mitmErr)
	}
	if _, statErr := os.Stat(mitmFPPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("MITM TLS fingerprint must NOT be persisted after channel-binding rejection, statErr=%v", statErr)
	}

	// 3. Direct connection with explicit TLSCertFP (realCAFP) succeeds cleanly with channel binding!
	directClient, err := NewNodeClient(ClientConfig{
		HubURL:            realHubURL,
		NodeID:            "no-tofu-node",
		NodeName:          "no-tofu-node",
		JoinToken:         tok1,
		PrivateKey:        priv1,
		TLSCertFP:         realCAFP,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	dCtx, dCancel := context.WithCancel(ctx)
	dDone := make(chan struct{})
	go func() {
		defer close(dDone)
		_ = directClient.Run(dCtx)
	}()
	waitForCondition(t, 4*time.Second, directClient.Connected, "pinned direct client connected with TLS channel binding")
	dCancel()
	<-dDone
}

func TestVerifyPinnedChainMultiHopHostnameEKUAndAutoTLSSANRotation(t *testing.T) {
	now := time.Now().UTC()

	// Build a 3-tier chain: Root CA -> Intermediate CA -> Server Leaf.
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Inter CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	interCert, _ := x509.ParseCertificate(interDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "hub.example.com"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"hub.example.com"},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	leafCert, _ := x509.ParseCertificate(leafDER)

	rootFP := CertSHA256FromDER(rootCert.Raw)
	chain := []*x509.Certificate{leafCert, interCert, rootCert}

	// 1. Multi-hop chain verifies when serverName matches SAN.
	if fp, err := verifyPinnedChain(chain, rootFP, "hub.example.com", now); err != nil || fp != rootFP {
		t.Fatalf("multi-hop verifyPinnedChain failed: fp=%q err=%v", fp, err)
	}
	// 2. Hostname mismatch MUST be rejected.
	if _, err := verifyPinnedChain(chain, rootFP, "evil.example.com", now); err == nil {
		t.Fatal("expected hostname mismatch to be rejected by verifyPinnedChain")
	}
	// 3. Leaf with ClientAuth-only EKU MUST be rejected even on direct leaf pin.
	clientOnlyTmpl := *leafTmpl
	clientOnlyTmpl.SerialNumber = big.NewInt(4)
	clientOnlyTmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientOnlyDER, _ := x509.CreateCertificate(rand.Reader, &clientOnlyTmpl, interCert, &leafKey.PublicKey, interKey)
	clientOnlyCert, _ := x509.ParseCertificate(clientOnlyDER)
	if _, err := verifyPinnedChain([]*x509.Certificate{clientOnlyCert}, CertSHA256FromDER(clientOnlyCert.Raw), "hub.example.com", now); err == nil {
		t.Fatal("expected ClientAuth-only leaf cert to be rejected")
	}

	// 4. EnsureAutoTLS must rotate leaf (keeping same CA) when extraHosts adds a new SAN.
	dir := t.TempDir()
	certPath, _, caFP1, err := EnsureAutoTLS(dir, []string{"hub1.example.com"})
	if err != nil {
		t.Fatalf("EnsureAutoTLS initial: %v", err)
	}
	leafFP1, _ := CertSHA256Fingerprint(certPath)
	_, _, caFP2, err := EnsureAutoTLS(dir, []string{"hub1.example.com", "hub2.example.com"})
	if err != nil {
		t.Fatalf("EnsureAutoTLS expanded SANs: %v", err)
	}
	leafFP2, _ := CertSHA256Fingerprint(certPath)
	if caFP1 != caFP2 {
		t.Fatalf("CA rotated unexpectedly on SAN change: %s vs %s", caFP1, caFP2)
	}
	if leafFP1 == leafFP2 {
		t.Fatal("expected leaf cert to rotate when new SAN hub2.example.com was added")
	}
	pemBytes, _ := os.ReadFile(certPath)
	blk, _ := pem.Decode(pemBytes)
	parsedLeaf, _ := x509.ParseCertificate(blk.Bytes)
	if err := parsedLeaf.VerifyHostname("hub2.example.com"); err != nil {
		t.Fatalf("rotated AutoTLS leaf missing new SAN hub2.example.com: %v", err)
	}
}

func TestMicrosecondHashTruncationAndVerifySignedChain(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := GenerateKeyPair()

	tsNano := time.Date(2026, 12, 24, 17, 5, 10, 123456789, time.UTC)
	ev1 := core.SignedEvent{
		Seq:         1,
		NodeID:      "pg-node",
		EventType:   "audit",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"a":1}`,
		TS:          tsNano,
	}
	if err := SignEvent(priv, &ev1); err != nil {
		t.Fatalf("SignEvent 1: %v", err)
	}
	if ev1.TS.Nanosecond()%1000 != 0 {
		t.Fatalf("expected SignEvent to truncate TS to microsecond precision, got ns=%d", ev1.TS.Nanosecond())
	}

	// Simulate PostgreSQL TIMESTAMPTZ microsecond round-trip.
	ev1PG := ev1
	ev1PG.TS = ev1.TS.Truncate(time.Microsecond)
	if err := VerifyEventSignature(pub, ev1PG); err != nil {
		t.Fatalf("VerifyEventSignature failed after microsecond round-trip: %v", err)
	}

	ev2 := core.SignedEvent{
		Seq:         2,
		NodeID:      "pg-node",
		EventType:   "audit",
		PrevHash:    ev1.Hash,
		PayloadJSON: `{"a":2}`,
		TS:          tsNano.Add(time.Second),
	}
	if err := SignEvent(priv, &ev2); err != nil {
		t.Fatalf("SignEvent 2: %v", err)
	}

	if err := VerifySignedChain(pub, []core.SignedEvent{ev1PG, ev2}, true); err != nil {
		t.Fatalf("VerifySignedChain valid chain failed: %v", err)
	}
	if err := VerifySignedChain(otherPub, []core.SignedEvent{ev1PG, ev2}, true); err == nil {
		t.Fatal("expected VerifySignedChain to fail with wrong public key")
	}
	if err := VerifySignedChain(pub, []core.SignedEvent{ev2}, true); err == nil {
		t.Fatal("expected VerifySignedChain(requireGenesis=true) to reject chain starting at seq 2")
	}
	if err := VerifySignedChain(pub, []core.SignedEvent{ev2}, false); err != nil {
		t.Fatalf("VerifySignedChain(requireGenesis=false) failed on valid tail: %v", err)
	}
}

func TestHandshakePerIPLimitAndSpoofFloodNoNodeLockNoOnTamper(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	var tamperCalls atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
			tamperCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	sha := strings.Repeat("d", 64)

	tok, _ := srv.CreateJoinToken("victim-node")
	_, legitPriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "victim-node", tok, legitPriv, sha); err != nil {
		t.Fatalf("enroll victim-node: %v", err)
	}

	// 1. Per-IP concurrency limit (4): 4 stalled pre-auth WS sockets from 127.0.0.1 succeed,
	//    5th pre-auth socket from SAME IP fails fast with HTTP 429 before global handshakeSem!
	var heldConns []*websocket.Conn
	for i := 0; i < maxPerIPHandshakes; i++ {
		c, _, dErr := websocket.Dial(ctx, wsURL, nil)
		if dErr != nil {
			t.Fatalf("pre-auth dial #%d failed: %v", i, dErr)
		}
		heldConns = append(heldConns, c)
	}
	defer func() {
		for _, c := range heldConns {
			_ = c.CloseNow()
		}
	}()

	_, resp5, err5 := websocket.Dial(ctx, wsURL, nil)
	if err5 == nil || resp5 == nil || resp5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 5th concurrent pre-auth handshake from same IP to get HTTP 429, got resp=%v err=%v", resp5, err5)
	}
	for _, c := range heldConns {
		_ = c.CloseNow()
	}
	heldConns = nil
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		defer srv.mu.RUnlock()
		return srv.ipHandshakes["127.0.0.1"] == 0
	}, "per-IP handshake slots released")

	// 2. Spoof flood MUST NOT block on victim-node's nodeLock, MUST rate-limit DB writes,
	//    and MUST NEVER invoke OnTamper!
	nodeLock := srv.getNodeLock("victim-node")
	nodeLock.Lock()
	doneSpoof := make(chan error, 1)
	go func() {
		_, roguePriv, _ := GenerateKeyPair()
		doneSpoof <- doSingleHello(ctx, wsURL, "victim-node", "", roguePriv, sha)
	}()
	select {
	case sErr := <-doneSpoof:
		if sErr == nil || !strings.Contains(sErr.Error(), "node_identity_tampered") {
			nodeLock.Unlock()
			t.Fatalf("expected node_identity_tampered while nodeLock held, got: %v", sErr)
		}
	case <-time.After(2 * time.Second):
		nodeLock.Unlock()
		t.Fatal("unauthenticated spoof blocked waiting on victim-node nodeLock!")
	}
	nodeLock.Unlock()

	if got := tamperCalls.Load(); got != 0 {
		t.Fatalf("OnTamper called %d times on unauthenticated spoof, want 0", got)
	}
}

func TestDurableOfflineWALCrashRecoveryAndCompaction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var maydayMu sync.Mutex
	var receivedMaydays []core.SignedEvent
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnMayday: func(_ context.Context, _ core.NodeInfo, ev core.SignedEvent) {
			maydayMu.Lock()
			receivedMaydays = append(receivedMaydays, ev)
			maydayMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("wal-node")
	pub, priv, _ := GenerateKeyPair()
	dataDir := t.TempDir()
	keyPath := filepath.Join(dataDir, "keys", "node.key")
	walPath := filepath.Join(dataDir, "pending_events.jsonl")
	sha := strings.Repeat("e", 64)

	// 1. Offline client emits 3 normal events + 1 urgent MAYDAY and "crashes" without Close() or connecting.
	c1, err := NewNodeClient(ClientConfig{
		HubURL:          wsURL,
		NodeID:          "wal-node",
		NodeName:        "wal-node",
		JoinToken:       tok,
		PrivateKey:      priv,
		KeyPath:         keyPath,
		AllowInsecureWS: true,
		BinarySHA256:    sha,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := c1.EnqueueEvent(ctx, "offline_ev", map[string]any{"n": i}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("offline EnqueueEvent %d err = %v, want ErrNotConnected", i, err)
		}
	}
	if err := c1.SendMayday(ctx, "MAYDAY_CRASH_TEST", map[string]any{"file": "/etc/vigil/config.yaml"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("offline SendMayday err = %v, want ErrNotConnected", err)
	}

	fi, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("expected pending_events.jsonl at %s: %v", walPath, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("pending_events.jsonl perm = %o, want 0600", perm)
	}
	// Simulate a truncated torn write at EOF before restart.
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"kind":"event","truncated_torn_line`)
	_ = f.Close()

	// 2. Restarted NodeClient recovers all 3 events + 1 priority MAYDAY from WAL and replays cleanly!
	c2, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "wal-node",
		NodeName:          "wal-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(restarted): %v", err)
	}
	c2.chainFlushInterval = 20 * time.Millisecond

	rCtx, rCancel := context.WithCancel(ctx)
	rDone := make(chan struct{})
	go func() {
		defer close(rDone)
		_ = c2.Run(rCtx)
	}()

	waitForCondition(t, 4*time.Second, func() bool {
		return c2.Connected() && c2.AckedSeq() == 4
	}, "restarted client replayed and acked all 4 WAL events")

	evs, err := st.ListSignedEvents(ctx, "wal-node", 0, 10)
	if err != nil || len(evs) != 4 {
		t.Fatalf("expected 4 signed events on Hub, got %d (err=%v)", len(evs), err)
	}
	if err := VerifySignedChain(pub, evs, true); err != nil {
		t.Fatalf("VerifySignedChain failed on WAL-recovered chain: %v", err)
	}
	// Priority MAYDAY must be promoted ahead of normal offline events (seq 1).
	if evs[0].EventType != "MAYDAY_CRASH_TEST" {
		t.Fatalf("expected MAYDAY promoted to seq 1, got %q", evs[0].EventType)
	}

	rCancel()
	<-rDone
	_ = c2.Close()

	// After ack + compaction, pending_events.jsonl MUST be empty (0 bytes).
	compacted, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read compacted WAL: %v", err)
	}
	if len(compacted) != 0 {
		t.Fatalf("expected compacted WAL to be empty after all events acked, got %d bytes: %s", len(compacted), string(compacted))
	}
}

type blockingNotifier struct {
	mu        sync.Mutex
	blockCh   chan struct{}
	incidents []*core.Incident
}

func (b *blockingNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if b.blockCh != nil {
		select {
		case <-b.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	b.mu.Lock()
	cp := *inc
	b.incidents = append(b.incidents, &cp)
	b.mu.Unlock()
	return nil
}

func (b *blockingNotifier) NotifyText(_ context.Context, _ string) error { return nil }

func TestWatchdogAsyncCoalescingMassOutageAndNonBlockingClose(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	blockCh := make(chan struct{})
	notif := &blockingNotifier{blockCh: blockCh}
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		Notifier:         notif,
		HeartbeatTimeout: 30 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.watchdogCoalesceWindow = 80 * time.Millisecond
	srv.mu.Unlock()
	defer srv.Close()

	staleHB := time.Now().UTC().Add(-5 * time.Minute)
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("mass-node-%d", i)
		_ = st.UpsertNode(ctx, &core.NodeInfo{
			ID:            id,
			Name:          id,
			Status:        core.NodeStatusOnline,
			LastHeartbeat: staleHB,
			UpdatedAt:     staleHB,
		})
	}

	// CheckHeartbeats MUST return immediately even while Notifier is completely blocked!
	start := time.Now()
	srv.CheckHeartbeats(ctx, time.Now().UTC())
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("CheckHeartbeats stalled on slow notifier: elapsed=%v", elapsed)
	}

	// Unblock notifier and verify 4 simultaneous disconnects coalesced into ONE summary alert!
	close(blockCh)
	waitForCondition(t, 3*time.Second, func() bool {
		notif.mu.Lock()
		defer notif.mu.Unlock()
		return len(notif.incidents) == 1
	}, "coalesced mass-outage summary delivered")

	notif.mu.Lock()
	got := notif.incidents[0]
	notif.mu.Unlock()
	if !strings.Contains(got.Title, "4 nodes offline") {
		t.Fatalf("expected mass-outage summary title mentioning 4 nodes offline, got %q", got.Title)
	}
	if _, err := srv.ProbeNodeExternal(ctx, "http://127.0.0.1:80/"); !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("expected ProbeNodeExternal(127.0.0.1) wrapped netguard.ErrBlockedIP, got %v", err)
	}
}

type enrollFailStore struct {
	*store.MemoryStore
	mu              sync.Mutex
	failSetBaseline error
	failUpsertNode  error
}

func (s *enrollFailStore) SetBaseline(ctx context.Context, key, valueJSON string) error {
	s.mu.Lock()
	err := s.failSetBaseline
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.MemoryStore.SetBaseline(ctx, key, valueJSON)
}

func (s *enrollFailStore) UpsertNode(ctx context.Context, node *core.NodeInfo) error {
	s.mu.Lock()
	err := s.failUpsertNode
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.MemoryStore.UpsertNode(ctx, node)
}

func TestEnrollmentAtomicityNodeIDBindingPendingBinaryRollingUpgradeAndMutedTamper(t *testing.T) {
	ctx := context.Background()
	st := &enrollFailStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		LocalNodeName:    "hub-self",
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
			tamperCount.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// 1. Reserved node names ("local", LocalNodeName) and invalid node IDs rejected.
	if _, err := srv.CreateJoinToken("local"); err == nil {
		t.Fatal("expected CreateJoinToken(\"local\") rejected")
	}
	if _, err := srv.CreateJoinToken("hub-self"); err == nil {
		t.Fatal("expected CreateJoinToken(\"hub-self\") rejected")
	}
	if _, err := srv.CreateJoinToken("../evil"); err == nil {
		t.Fatal("expected CreateJoinToken(\"../evil\") rejected")
	}

	// 2. Strict token nodeID binding: token for "edge-1" rejects NodeID="edge-2" even when NodeName="edge-1".
	tok1, err := srv.CreateJoinToken("edge-1")
	if err != nil {
		t.Fatal(err)
	}
	pub1, priv1, _ := GenerateKeyPair()
	binV1 := strings.Repeat("1", 64)
	binV2 := strings.Repeat("2", 64)

	{
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		var chEnv Envelope
		_ = wsjson.Read(ctx, c, &chEnv)
		var ch ChallengePayload
		_ = json.Unmarshal(chEnv.Payload, &ch)
		hp := HelloPayload{
			JoinToken:    tok1,
			NodeID:       "edge-2",
			NodeName:     "edge-1", // Spoofed NodeName matching token must NOT bypass strict nodeID == jt.name!
			PubKey:       EncodePublicKey(pub1),
			Nonce:        ch.Nonce,
			BinarySHA256: binV1,
		}
		he, _ := marshalEnvelope(MsgHello, "", "edge-2", hp, SignBytes(priv1, canonicalHelloBytes(hp)))
		_ = wsjson.Write(ctx, c, he)
		var resp Envelope
		_ = wsjson.Read(ctx, c, &resp)
		_ = c.CloseNow()
		if resp.Type != MsgError || !strings.Contains(string(resp.Payload), "invalid_token") {
			t.Fatalf("expected strict token binding rejection, got %+v", resp)
		}
	}

	// 3. Atomic fail-closed enrollment: DB failure on UpsertNode must NOT consume token or pollute pinnedKeys.
	st.mu.Lock()
	st.failUpsertNode = errors.New("db write error")
	st.mu.Unlock()
	if err := doSingleHello(ctx, wsURL, "edge-1", tok1, priv1, binV1); err == nil || !strings.Contains(err.Error(), "store_error") {
		t.Fatalf("expected store_error on DB failure during enrollment, got: %v", err)
	}
	srv.mu.RLock()
	_, inPinned := srv.pinnedKeys["edge-1"]
	srv.mu.RUnlock()
	if inPinned {
		t.Fatal("failed enrollment leaked pubkey into srv.pinnedKeys")
	}

	// Once DB recovers, the SAME unconsumed token succeeds cleanly!
	st.mu.Lock()
	st.failUpsertNode = nil
	st.mu.Unlock()
	conn1, _ := dialAndHello(t, ctx, wsURL, "edge-1", tok1, priv1, binV1)

	// 4. Reconnect with different hello.NodeName must NOT overwrite Hub-owned node.Name.
	conn1.CloseNow()
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.conns["edge-1"]
		srv.mu.RUnlock()
		return !ok
	}, "edge-1 closed")
	var nonce1 string
	{
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		var chEnv Envelope
		_ = wsjson.Read(ctx, c, &chEnv)
		var ch ChallengePayload
		_ = json.Unmarshal(chEnv.Payload, &ch)
		hp := HelloPayload{
			NodeID:       "edge-1",
			NodeName:     "hijacked-display-name",
			PubKey:       EncodePublicKey(pub1),
			Nonce:        ch.Nonce,
			BinarySHA256: binV1,
		}
		he, _ := marshalEnvelope(MsgHello, "", "edge-1", hp, SignBytes(priv1, canonicalHelloBytes(hp)))
		_ = wsjson.Write(ctx, c, he)
		var resp Envelope
		_ = wsjson.Read(ctx, c, &resp)
		if resp.Type != MsgHelloAck {
			t.Fatalf("expected HelloAck on reconnect, got %+v", resp)
		}
		nonce1 = ch.Nonce
		conn1 = c
	}
	defer conn1.CloseNow()
	n1, _ := st.GetNode(ctx, "edge-1")
	if n1.Name != "edge-1" {
		t.Fatalf("reconnecting node overwrote Hub-owned node.Name to %q, want edge-1", n1.Name)
	}

	// 5. Rolling upgrade with PendingBinarySHA256 via RePinAll:
	//    - Running binary binV1 continues heartbeating with ZERO tamper alerts.
	//    - Upgraded binary connects via MsgHello(binV2) -> promotes binV2 and clears PendingBinarySHA256 with ZERO alerts.
	//    - Subsequent downgrade back to binV1 is rejected as binary_tampered!
	updated, err := srv.RePinAll(ctx, binV2)
	if err != nil || len(updated) != 1 || updated[0].PendingBinarySHA256 != binV2 || updated[0].BinarySHA256 != binV1 {
		t.Fatalf("RePinAll rolling upgrade staging failed: updated=%+v err=%v", updated, err)
	}
	sendSignedHeartbeat(t, ctx, conn1, "edge-1", nonce1, priv1, binV1, 50, time.Now().UTC())
	waitForCondition(t, 2*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "edge-1" && n.UptimeSec == 50 {
				return true
			}
		}
		return false
	}, "old binary binV1 heartbeat accepted during rolling upgrade window")
	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected tamper alerts during rolling upgrade: %d", tamperCount.Load())
	}

	conn1.CloseNow()
	conn2, _ := dialAndHello(t, ctx, wsURL, "edge-1", "", priv1, binV2)
	defer conn2.CloseNow()
	waitForCondition(t, 2*time.Second, func() bool {
		n, err := st.GetNode(ctx, "edge-1")
		return err == nil && n.BinarySHA256 == binV2 && n.PendingBinarySHA256 == ""
	}, "PendingBinarySHA256 promoted to BinarySHA256 on first MsgHello(binV2)")
	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected tamper alerts after promotion: %d", tamperCount.Load())
	}
	conn2.CloseNow()
	if err := doSingleHello(ctx, wsURL, "edge-1", "", priv1, binV1); err == nil || !strings.Contains(err.Error(), "binary_tampered") {
		t.Fatalf("expected downgrade back to binV1 rejected with binary_tampered, got: %v", err)
	}

	// 6. Muted or ignored tamper incident MUST NEVER lift NodeStatusTampered!
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-muted-log",
		NodeID:      "edge-1",
		Source:      "hub",
		Title:       "LOG_TAMPERING",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusMuted,
		Fingerprint: "log_tampering:edge-1",
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	repinned, err := srv.RePinNode(ctx, "edge-1", binV2)
	if err != nil {
		t.Fatalf("RePinNode with muted log_tampering: %v", err)
	}
	if repinned.Status != core.NodeStatusTampered {
		t.Fatalf("muted log_tampering lifted NodeStatusTampered to %q!", repinned.Status)
	}
	// Clear binary pin -> MsgHeartbeat MUST NOT auto-pin!
	_ = st.UpdateIncidentStatus(ctx, "inc-muted-log", core.IncidentStatusResolved)
	if _, err := srv.RePinNode(ctx, "edge-1", ""); err != nil {
		t.Fatal(err)
	}
	conn3, nonce3 := dialAndHello(t, ctx, wsURL, "edge-1", "", priv1, "")
	defer conn3.CloseNow()
	sendSignedHeartbeat(t, ctx, conn3, "edge-1", nonce3, priv1, binV2, 99, time.Now().UTC())
	waitForCondition(t, 2*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "edge-1" && n.UptimeSec == 99 {
				return true
			}
		}
		return false
	}, "heartbeat processed with empty pinned hash")
	nAfterHB, _ := st.GetNode(ctx, "edge-1")
	if nAfterHB.BinarySHA256 != "" {
		t.Fatalf("MsgHeartbeat auto-pinned BinarySHA256=%q, want empty (auto-pin must occur only on MsgHello)", nAfterHB.BinarySHA256)
	}
}

type blockingToolRegistry struct {
	releaseCh chan struct{}
	started   atomic.Int32
}

func (b *blockingToolRegistry) Register(core.Tool)                 {}
func (b *blockingToolRegistry) Get(string) (core.Tool, bool)       { return nil, false }
func (b *blockingToolRegistry) List(core.ToolMode) []core.ToolSpec { return nil }
func (b *blockingToolRegistry) ListAll() []core.ToolSpec           { return nil }
func (b *blockingToolRegistry) Execute(ctx context.Context, call core.ToolCall, _ bool) core.ToolResult {
	b.started.Add(1)
	select {
	case <-b.releaseCh:
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
	case <-ctx.Done():
		return core.ToolResult{CallID: call.ID, Name: call.Name, IsError: true, Content: ctx.Err().Error()}
	}
}

func TestNodeClientCommandBusyAckDuplicateIDPayloadCapAndFutureEventReject(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		CommandTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("f", 64)
	tok, _ := srv.CreateJoinToken("cmd-node")
	_, priv, _ := GenerateKeyPair()
	toolsReg := &blockingToolRegistry{releaseCh: make(chan struct{})}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "cmd-node",
		NodeName:          "cmd-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		Tools:             toolsReg,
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
	waitForCondition(t, 3*time.Second, client.Connected, "cmd-node connected")

	// 1. Saturate all 8 cmdSem slots with blocking commands.
	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentCommands; i++ {
		wg.Add(1)
		id := fmt.Sprintf("cmd-block-%d", i)
		go func(cmdID string) {
			defer wg.Done()
			_, _ = srv.DispatchCommand(ctx, "cmd-node", core.CommandRequest{ID: cmdID, Action: "slow_op", TimeoutSec: 5})
		}(id)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return toolsReg.started.Load() == maxConcurrentCommands
	}, "all 8 command slots saturated")

	// 2. Duplicate in-flight command ID MUST return ErrDuplicateCommandID!
	if _, err := srv.DispatchCommand(ctx, "cmd-node", core.CommandRequest{ID: "cmd-block-0", Action: "slow_op", TimeoutSec: 2}); !errors.Is(err, ErrDuplicateCommandID) {
		t.Fatalf("duplicate in-flight req.ID err = %v, want ErrDuplicateCommandID", err)
	}

	// 3. 9th command MUST NOT block WS reader — returns signed "node busy" ack immediately!
	busyResp, err := srv.DispatchCommand(ctx, "cmd-node", core.CommandRequest{ID: "cmd-9-busy", Action: "slow_op", TimeoutSec: 3})
	if err != nil {
		t.Fatalf("9th command while saturated failed: %v", err)
	}
	if busyResp.OK || !strings.Contains(busyResp.Error, "node busy") {
		t.Fatalf("9th command resp = %+v, want OK=false with 'node busy'", busyResp)
	}

	// 4. Oversized 2.5 MiB event payload is capped/truncated < 1.5 MiB before signing and delivered cleanly!
	bigEv, err := client.EnqueueEvent(ctx, "huge_signal", map[string]any{"blob": strings.Repeat("X", 2500*1024)})
	if err != nil {
		t.Fatalf("EnqueueEvent(2.5 MiB): %v", err)
	}
	if len(bigEv.PayloadJSON) > maxEventPayloadBytes {
		t.Fatalf("capped PayloadJSON size = %d, want <= %d", len(bigEv.PayloadJSON), maxEventPayloadBytes)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return client.AckedSeq() >= bigEv.Seq
	}, "capped oversized event acked without StatusMessageTooBig")

	// 5. Canceling client while all 8 commands are blocked exits cleanly without deadlock!
	cCancel()
	select {
	case <-cDone:
	case <-time.After(3 * time.Second):
		t.Fatal("NodeClient.Run deadlocked on disconnect with saturated command slots!")
	}
	close(toolsReg.releaseCh)
	wg.Wait()

	// 6. Future-dated signed event (> now + 5m) MUST be rejected with future_event_ts and NOT persisted!
	rawConn, _ := dialAndHello(t, ctx, wsURL, "cmd-node", "", priv, sha)
	defer rawConn.CloseNow()
	futureEv := core.SignedEvent{
		Seq:         bigEv.Seq + 1,
		NodeID:      "cmd-node",
		EventType:   "signal",
		PrevHash:    bigEv.Hash,
		PayloadJSON: `{"year":2099}`,
		TS:          time.Now().UTC().Add(20 * time.Minute),
	}
	if err := SignEvent(priv, &futureEv); err != nil {
		t.Fatal(err)
	}
	fEnv, _ := marshalEnvelope(MsgEvent, "future-1", "cmd-node", futureEv, futureEv.Signature)
	if err := wsjson.Write(ctx, rawConn, fEnv); err != nil {
		t.Fatal(err)
	}
	var errEnv Envelope
	if err := wsjson.Read(ctx, rawConn, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected future_event_ts MsgError, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "future_event_ts" {
		t.Fatalf("error code = %q, want future_event_ts", ep.Code)
	}
	last, _ := st.GetLastSignedEvent(ctx, "cmd-node")
	if last == nil || last.Seq != bigEv.Seq {
		t.Fatalf("future event polluted event_chain: last=%+v, want seq=%d", last, bigEv.Seq)
	}
}

func TestWALReplayUnderTightRateLimiterZeroFalseTampering(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Replay 260 offline WAL events into a Hub with a tight eventLimiter (burst=8, 120/s):
	//    ALL 260 events MUST arrive in strict hash-chain order with ZERO LOG_TAMPERING and ZERO quarantine.
	st := store.NewMemoryStore()
	defer st.Close()

	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
			tamperCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	srv.mu.Lock()
	srv.eventRateBurst = 8
	srv.eventRatePerSec = 120
	srv.mu.Unlock()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("c", 64)
	tok, err := srv.CreateJoinToken("wal-burst-node")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	keyPath := filepath.Join(dataDir, "keys", "node.key")
	walPath := filepath.Join(dataDir, "pending_events.jsonl")

	const totalWALEvents = 260
	offlineClient, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "wal-burst-node",
		NodeName:          "wal-burst-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		WALPath:           walPath,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		BufferSize:        512,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(offline): %v", err)
	}
	for i := 1; i <= totalWALEvents; i++ {
		ev, eErr := offlineClient.EnqueueEvent(ctx, "signal:survival", map[string]any{"idx": i})
		if !errors.Is(eErr, ErrNotConnected) || ev == nil {
			t.Fatalf("offline EnqueueEvent %d = (%+v, %v), want (&ev, ErrNotConnected)", i, ev, eErr)
		}
	}
	if err := offlineClient.Close(); err != nil {
		t.Fatalf("offlineClient.Close: %v", err)
	}

	// Simulate node restart recovering all 260 events from pending_events.jsonl and connecting to Hub.
	replayClient, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "wal-burst-node",
		NodeName:          "wal-burst-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		WALPath:           walPath,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		BufferSize:        512,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    25 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(replay): %v", err)
	}
	if got := replayClient.BufferedCount(); got != totalWALEvents {
		t.Fatalf("recovered WAL BufferedCount = %d, want %d", got, totalWALEvents)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = replayClient.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
		_ = replayClient.Close()
	}()

	waitForCondition(t, 15*time.Second, func() bool {
		return replayClient.Connected() && replayClient.AckedSeq() == totalWALEvents
	}, "all 260 WAL events replayed and durably acknowledged under tight burst=8 limiter")

	// Live event immediately after paced replay MUST also succeed cleanly.
	liveEv, err := replayClient.EnqueueEvent(ctx, "signal:post_replay", map[string]any{"live": true})
	if err != nil || liveEv == nil || liveEv.Seq != totalWALEvents+1 {
		t.Fatalf("post-replay EnqueueEvent = (%+v, %v), want seq=%d", liveEv, err, totalWALEvents+1)
	}
	waitForCondition(t, 5*time.Second, func() bool {
		return replayClient.AckedSeq() == totalWALEvents+1
	}, "post-replay live event acknowledged")

	evs, err := st.ListSignedEvents(ctx, "wal-burst-node", 0, totalWALEvents+10)
	if err != nil {
		t.Fatalf("ListSignedEvents: %v", err)
	}
	if len(evs) != totalWALEvents+1 {
		t.Fatalf("stored event count = %d, want %d", len(evs), totalWALEvents+1)
	}
	if err := VerifySignedChain(pub, evs, true); err != nil {
		t.Fatalf("VerifySignedChain failed on 261 replayed+live events: %v", err)
	}
	if tamperCount.Load() != 0 {
		t.Fatalf("false LOG_TAMPERING callbacks fired during rate-limited WAL replay: %d", tamperCount.Load())
	}
	nodeRec, err := st.GetNode(ctx, "wal-burst-node")
	if err != nil || nodeRec.Status != core.NodeStatusOnline {
		t.Fatalf("node status after replay = %+v (err=%v), want online (no false quarantine)", nodeRec, err)
	}
	if _, err := st.GetIncidentByFingerprint(ctx, "wal-burst-node", "log_tampering:wal-burst-node"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected zero log_tampering incidents, got err=%v", err)
	}

	// 2. Direct Hub-side raw-frame verification of rateLimitedExpectedSeq separation:
	//    - Pipelined ev.Seq > rateLimitedExpectedSeq after token refill -> rate_limited (NOT LOG_TAMPERING).
	//    - Expected ev.Seq == rateLimitedExpectedSeq -> clears rateLimitedExpectedSeq and appends cleanly.
	//    - Forged signature OR lower seq rewrite while rateLimitedExpectedSeq > 0 -> STILL triggers real LOG_TAMPERING!
	srv.mu.Lock()
	srv.eventRateBurst = 2
	srv.eventRatePerSec = 5 // 1 token every 200ms (wide margin against -race scheduler jitter)
	srv.mu.Unlock()

	makeChain := func(nodeID string, pkey []byte, count int) []core.SignedEvent {
		out := make([]core.SignedEvent, 0, count)
		prevHash := GenesisHash
		for seq := 1; seq <= count; seq++ {
			ev := core.SignedEvent{
				Seq:         int64(seq),
				NodeID:      nodeID,
				EventType:   "signal:test",
				PrevHash:    prevHash,
				PayloadJSON: fmt.Sprintf(`{"n":%d}`, seq),
				TS:          time.Now().UTC().Truncate(time.Microsecond),
			}
			if err := SignEvent(pkey, &ev); err != nil {
				t.Fatalf("SignEvent %d: %v", seq, err)
			}
			prevHash = ev.Hash
			out = append(out, ev)
		}
		return out
	}

	tokRaw, _ := srv.CreateJoinToken("pipe-node")
	_, privRaw, _ := GenerateKeyPair()
	chainRaw := makeChain("pipe-node", privRaw, 6)
	rawConn, _ := dialAndHello(t, ctx, wsURL, "pipe-node", tokRaw, privRaw, sha)
	defer rawConn.CloseNow()

	sendAndRead := func(c *websocket.Conn, ev core.SignedEvent) Envelope {
		t.Helper()
		env, mErr := marshalEnvelope(MsgEvent, fmt.Sprintf("%s-%d", ev.NodeID, ev.Seq), ev.NodeID, ev, ev.Signature)
		if mErr != nil {
			t.Fatal(mErr)
		}
		if wErr := wsjson.Write(ctx, c, env); wErr != nil {
			t.Fatalf("wsjson.Write seq=%d: %v", ev.Seq, wErr)
		}
		var resp Envelope
		rCtx, rCancel := context.WithTimeout(ctx, 2*time.Second)
		defer rCancel()
		if rErr := wsjson.Read(rCtx, c, &resp); rErr != nil {
			t.Fatalf("wsjson.Read seq=%d: %v", ev.Seq, rErr)
		}
		return resp
	}

	// Drain burst=2 with seq 1 & seq 2.
	for _, ev := range chainRaw[:2] {
		if resp := sendAndRead(rawConn, ev); resp.Type != MsgEventAck {
			t.Fatalf("seq %d resp = %+v, want MsgEventAck", ev.Seq, resp)
		}
	}
	// Seq 3 hits empty bucket -> sets rateLimitedExpectedSeq=3, returns rate_limited.
	resp3RL := sendAndRead(rawConn, chainRaw[2])
	if resp3RL.Type != MsgError || !strings.Contains(string(resp3RL.Payload), `"rate_limited"`) {
		t.Fatalf("seq 3 under empty bucket = %+v, want MsgError(rate_limited)", resp3RL)
	}
	// Wait 230ms so 1 token refills (<400ms so burst=2 does not refill 2 tokens), then send pipelined seq 5 (5 > 3):
	// MUST return rate_limited and MUST NOT trigger LOG_TAMPERING!
	time.Sleep(230 * time.Millisecond)
	resp5Pipe := sendAndRead(rawConn, chainRaw[4])
	if resp5Pipe.Type != MsgError || !strings.Contains(string(resp5Pipe.Payload), `"rate_limited"`) {
		t.Fatalf("pipelined seq 5 while rateLimitedExpectedSeq=3 got %+v, want MsgError(rate_limited)", resp5Pipe)
	}
	if nPipe, _ := st.GetNode(ctx, "pipe-node"); nPipe == nil || nPipe.Status == core.NodeStatusTampered {
		t.Fatalf("pipelined seq 5 falsely quarantined pipe-node: %+v", nPipe)
	}
	// Wait 230ms, then send expected seq 3 -> clears rateLimitedExpectedSeq and acks cleanly!
	time.Sleep(230 * time.Millisecond)
	if resp3OK := sendAndRead(rawConn, chainRaw[2]); resp3OK.Type != MsgEventAck {
		t.Fatalf("resumed seq 3 resp = %+v, want MsgEventAck", resp3OK)
	}
	// Trigger rateLimitedExpectedSeq=4 immediately (bucket empty again).
	resp4RL := sendAndRead(rawConn, chainRaw[3])
	if resp4RL.Type != MsgError || !strings.Contains(string(resp4RL.Payload), `"rate_limited"`) {
		t.Fatalf("seq 4 under empty bucket = %+v, want MsgError(rate_limited)", resp4RL)
	}
	// Wait 230ms for token refill, then send forged signature on seq 5 -> MUST STILL trigger real LOG_TAMPERING!
	time.Sleep(230 * time.Millisecond)
	forged := chainRaw[4]
	forged.PayloadJSON = `{"tampered":true}`
	respForged := sendAndRead(rawConn, forged)
	if respForged.Type != MsgError || !strings.Contains(string(respForged.Payload), `"log_tampering"`) {
		t.Fatalf("forged signature while rateLimitedExpectedSeq=4 got %+v, want MsgError(log_tampering)", respForged)
	}
	if nPipe, _ := st.GetNode(ctx, "pipe-node"); nPipe == nil || nPipe.Status != core.NodeStatusTampered {
		t.Fatalf("expected pipe-node quarantined on forged signature, got %+v", nPipe)
	}

	// Lower-seq rewrite (< rateLimitedExpectedSeq) while rate-limited MUST ALSO trigger real LOG_TAMPERING!
	tokLow, _ := srv.CreateJoinToken("lowseq-node")
	_, privLow, _ := GenerateKeyPair()
	chainLow := makeChain("lowseq-node", privLow, 4)
	lowConn, _ := dialAndHello(t, ctx, wsURL, "lowseq-node", tokLow, privLow, sha)
	defer lowConn.CloseNow()
	for _, ev := range chainLow[:2] {
		if resp := sendAndRead(lowConn, ev); resp.Type != MsgEventAck {
			t.Fatalf("lowseq %d resp = %+v, want MsgEventAck", ev.Seq, resp)
		}
	}
	if resp := sendAndRead(lowConn, chainLow[2]); resp.Type != MsgError || !strings.Contains(string(resp.Payload), `"rate_limited"`) {
		t.Fatalf("lowseq seq 3 expected rate_limited, got %+v", resp)
	}
	time.Sleep(230 * time.Millisecond)
	// Rewrite seq 1 with a different payload/hash (valid signature, seq 1 < rateLimitedExpectedSeq 3).
	rewriteEv := core.SignedEvent{
		Seq:         1,
		NodeID:      "lowseq-node",
		EventType:   "signal:rewritten",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"rewritten":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(privLow, &rewriteEv); err != nil {
		t.Fatal(err)
	}
	respRewrite := sendAndRead(lowConn, rewriteEv)
	if respRewrite.Type != MsgError || !strings.Contains(string(respRewrite.Payload), `"log_tampering"`) {
		t.Fatalf("lower-seq rewrite while rateLimitedExpectedSeq=3 got %+v, want MsgError(log_tampering)", respRewrite)
	}
	if nLow, _ := st.GetNode(ctx, "lowseq-node"); nLow == nil || nLow.Status != core.NodeStatusTampered {
		t.Fatalf("expected lowseq-node quarantined on lower-seq rewrite, got %+v", nLow)
	}

	// 3. Sliding-window per-window timeout on dead socket triggers clean reconnect and succeeds on session 2!
	hubPub, hubPriv, _ := GenerateKeyPair()
	var attempts atomic.Int32
	var session2Acked atomic.Int32
	flakyHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, aErr := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if aErr != nil {
			return
		}
		defer conn.CloseNow()
		attempt := attempts.Add(1)
		nonce := fmt.Sprintf("nonce-%d", attempt)
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
			Nonce:       nonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}, "")
		_ = wsjson.Write(r.Context(), conn, chEnv)
		var helloEnv Envelope
		if wsjson.Read(r.Context(), conn, &helloEnv) != nil {
			return
		}
		var hp HelloPayload
		_ = json.Unmarshal(helloEnv.Payload, &hp)
		ackPayload := HelloAckPayload{
			Accepted:    true,
			NodeID:      hp.NodeID,
			ClientNonce: hp.ClientNonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hp.NodeID, ackPayload, SignBytes(hubPriv, canonicalHelloAckBytes(ackPayload)))
		_ = wsjson.Write(r.Context(), conn, ackEnv)

		if attempt == 1 {
			// Blackhole all replay frames without sending MsgEventAck -> must hit replayWindowTimeout!
			for {
				var env Envelope
				if wsjson.Read(r.Context(), conn, &env) != nil {
					return
				}
			}
		}
		// Session 2: ACK every replayed event cleanly.
		for {
			var env Envelope
			if wsjson.Read(r.Context(), conn, &env) != nil {
				return
			}
			if env.Type == MsgEvent {
				var ev core.SignedEvent
				_ = json.Unmarshal(env.Payload, &ev)
				ack := EventAckPayload{
					NodeID:       hp.NodeID,
					AckSeq:       uint64(ev.Seq),
					AckHash:      ev.Hash,
					SessionNonce: nonce,
					TS:           time.Now().UTC(),
				}
				eAck, _ := marshalEnvelope(MsgEventAck, "", hp.NodeID, ack, SignBytes(hubPriv, canonicalEventAckBytes(ack)))
				_ = wsjson.Write(r.Context(), conn, eAck)
				session2Acked.Add(1)
			}
		}
	}))
	defer flakyHub.Close()

	_, winPriv, _ := GenerateKeyPair()
	winClient, err := NewNodeClient(ClientConfig{
		HubURL:            "ws" + strings.TrimPrefix(flakyHub.URL, "http") + "/ws",
		NodeID:            "window-timeout-node",
		NodeName:          "window-timeout-node",
		PrivateKey:        winPriv,
		PinnedHubFP:       PubKeyFingerprint(hubPub),
		AllowInsecureWS:   true,
		BufferSize:        64,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	winClient.mu.Lock()
	winClient.replayWindowTimeout = 120 * time.Millisecond
	winClient.mu.Unlock()
	for i := 1; i <= 20; i++ {
		_, _ = winClient.EnqueueEvent(ctx, "signal:win", map[string]any{"i": i})
	}
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan struct{})
	go func() {
		defer close(wDone)
		_ = winClient.Run(wCtx)
	}()
	defer func() {
		wCancel()
		<-wDone
	}()
	waitForCondition(t, 5*time.Second, func() bool {
		return attempts.Load() >= 2 && winClient.Connected() && winClient.AckedSeq() == 20 && session2Acked.Load() == 20
	}, "dead-socket replay window timed out and reconnected cleanly to deliver all 20 events")
}

func TestUnquarantineNodeClearsTamperAndAllowsReconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("b", 64)
	tok, err := srv.CreateJoinToken("quar-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	conn1, _ := dialAndHello(t, ctx, wsURL, "quar-node", tok, priv, sha)
	ev1 := core.SignedEvent{
		Seq:         1,
		NodeID:      "quar-node",
		EventType:   "signal:ok",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"ok":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(priv, &ev1); err != nil {
		t.Fatal(err)
	}
	env1, _ := marshalEnvelope(MsgEvent, "quar-1", "quar-node", ev1, ev1.Signature)
	if err := wsjson.Write(ctx, conn1, env1); err != nil {
		t.Fatal(err)
	}
	var ack1 Envelope
	if err := wsjson.Read(ctx, conn1, &ack1); err != nil || ack1.Type != MsgEventAck {
		t.Fatalf("expected MsgEventAck for seq 1, got (%+v, %v)", ack1, err)
	}

	// Trigger real LOG_TAMPERING via seq gap (seq 5 when expecting seq 2).
	gapEv := core.SignedEvent{
		Seq:         5,
		NodeID:      "quar-node",
		EventType:   "signal:gap",
		PrevHash:    ev1.Hash,
		PayloadJSON: `{"gap":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(priv, &gapEv); err != nil {
		t.Fatal(err)
	}
	gapEnv, _ := marshalEnvelope(MsgEvent, "quar-5", "quar-node", gapEv, gapEv.Signature)
	if err := wsjson.Write(ctx, conn1, gapEnv); err != nil {
		t.Fatal(err)
	}
	var errEnv Envelope
	if err := wsjson.Read(ctx, conn1, &errEnv); err != nil || errEnv.Type != MsgError || !strings.Contains(string(errEnv.Payload), `"log_tampering"`) {
		t.Fatalf("expected log_tampering MsgError, got (%+v, %v)", errEnv, err)
	}
	_ = conn1.CloseNow()

	// Seed additional tamper incident classes (including a muted one) to verify UnquarantineNode resolves all of them.
	now := time.Now().UTC()
	extraTamperIncs := []*core.Incident{
		{
			ID:          "inc-bin-1",
			NodeID:      "quar-node",
			Source:      "hub",
			Title:       "BINARY_SHA256_CHANGED",
			Severity:    core.SeverityCritical,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "binary_sha256:quar-node",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-bin-changed-1",
			NodeID:      "quar-node",
			Source:      "hub",
			Title:       "BINARY_SHA256_CHANGED",
			Severity:    core.SeverityCritical,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "binary_sha256_changed:quar-node",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-id-muted-1",
			NodeID:      "quar-node",
			Source:      "hub",
			Title:       "NODE_IDENTITY_TAMPERED",
			Severity:    core.SeverityCritical,
			Status:      core.IncidentStatusMuted,
			Fingerprint: "node_identity_tampered:quar-node",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	for _, inc := range extraTamperIncs {
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident(%s): %v", inc.ID, err)
		}
	}

	// Verify node is quarantined: reconnect rejected and DispatchCommand refused.
	if err := doSingleHello(ctx, wsURL, "quar-node", "", priv, sha); err == nil || !strings.Contains(err.Error(), "node_tampered") {
		t.Fatalf("expected quarantined node reconnect rejected with node_tampered, got: %v", err)
	}
	if _, err := srv.DispatchCommand(ctx, "quar-node", core.CommandRequest{Action: "ping"}); !errors.Is(err, ErrNodeTampered) {
		t.Fatalf("expected ErrNodeTampered on quarantined node, got: %v", err)
	}

	// Validate HubDispatcher runtime assertion & input checks.
	var disp core.HubDispatcher = srv
	unq, ok := disp.(interface {
		UnquarantineNode(ctx context.Context, nodeID string) error
	})
	if !ok {
		t.Fatal("HubDispatcher (*hub.Server) does not implement UnquarantineNode(context.Context, string) error")
	}
	if err := unq.UnquarantineNode(ctx, "   "); err == nil {
		t.Fatal("expected error for empty node_id")
	}
	if err := unq.UnquarantineNode(ctx, "does-not-exist"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("UnquarantineNode(unknown) err = %v, want core.ErrNotFound", err)
	}

	// Unquarantine the node!
	if err := unq.UnquarantineNode(ctx, "quar-node"); err != nil {
		t.Fatalf("UnquarantineNode(quar-node): %v", err)
	}

	nodeAfter, err := st.GetNode(ctx, "quar-node")
	if err != nil || nodeAfter.Status != core.NodeStatusOffline {
		t.Fatalf("node status after UnquarantineNode = %+v (err=%v), want offline", nodeAfter, err)
	}
	for _, fp := range []string{
		"log_tampering:quar-node",
		"binary_sha256:quar-node",
		"binary_sha256_changed:quar-node",
		"node_identity_tampered:quar-node",
	} {
		inc, gErr := st.GetIncidentByFingerprint(ctx, "quar-node", fp)
		if gErr != nil || inc.Status != core.IncidentStatusResolved {
			t.Fatalf("tamper incident %s status = %+v (err=%v), want resolved", fp, inc, gErr)
		}
	}

	// Reconnect MUST now succeed cleanly without re-quarantining, and seq 2 appends cleanly!
	conn2, _ := dialAndHello(t, ctx, wsURL, "quar-node", "", priv, sha)
	defer conn2.CloseNow()

	waitForCondition(t, 3*time.Second, func() bool {
		n, gErr := st.GetNode(ctx, "quar-node")
		return gErr == nil && n.Status == core.NodeStatusOnline
	}, "unquarantined node transitioned to online on reconnect")

	ev2 := core.SignedEvent{
		Seq:         2,
		NodeID:      "quar-node",
		EventType:   "signal:recovered",
		PrevHash:    ev1.Hash,
		PayloadJSON: `{"recovered":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(priv, &ev2); err != nil {
		t.Fatal(err)
	}
	env2, _ := marshalEnvelope(MsgEvent, "quar-2", "quar-node", ev2, ev2.Signature)
	if err := wsjson.Write(ctx, conn2, env2); err != nil {
		t.Fatal(err)
	}
	var ack2 Envelope
	if err := wsjson.Read(ctx, conn2, &ack2); err != nil || ack2.Type != MsgEventAck {
		t.Fatalf("expected MsgEventAck for seq 2 after unquarantine, got (%+v, %v)", ack2, err)
	}
}
