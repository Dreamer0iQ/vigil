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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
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

func TestNodeClientPrePinnedTLSBlocksMITMBeforeSendingJoinToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Legitimate Auto-TLS Hub with 10-year Root CA + leaf chain.
	realTLSDir := t.TempDir()
	realTLS, realCAFP, _, err := NewAutoTLSServerConfig(realTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("NewAutoTLSServerConfig(real): %v", err)
	}
	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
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

	realURL, closeReal := startTLSServer(srv.Handler(), realTLS)
	defer closeReal()

	// 2. Rogue MITM server with its own Auto-TLS CA + leaf chain.
	mitmTLSDir := t.TempDir()
	mitmTLS, _, _, err := NewAutoTLSServerConfig(mitmTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("NewAutoTLSServerConfig(mitm): %v", err)
	}
	var httpReached atomic.Bool
	var joinTokenSeen atomic.Bool
	mitmURL, closeMITM := startTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpReached.Store(true)
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		var env Envelope
		if err := wsjson.Read(r.Context(), conn, &env); err == nil {
			if strings.Contains(string(env.Payload), "secret-join-tok") {
				joinTokenSeen.Store(true)
			}
		}
	}), mitmTLS)
	defer closeMITM()

	// Also build a forged-chain MITM presenting [rogueLeaf, realHubCA] (invalid signature from realCA).
	realCA, err := realTLS.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || len(realCA.Certificate) < 2 {
		t.Fatalf("load real Hub CA chain: %v", err)
	}
	mitmLeaf, err := mitmTLS.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || len(mitmLeaf.Certificate) < 1 {
		t.Fatalf("load mitm leaf cert: %v", err)
	}
	forgedCert := tls.Certificate{
		Certificate: [][]byte{mitmLeaf.Certificate[0], realCA.Certificate[1]},
		PrivateKey:  mitmLeaf.PrivateKey,
	}
	forgedURL, closeForged := startTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpReached.Store(true)
		http.Error(w, "mitm reached", http.StatusOK)
	}), &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{forgedCert},
	})
	defer closeForged()

	tok, err := srv.CreateJoinToken("pinned-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// 3. Pre-pinned client dialing rogue MITM MUST fail during TLS handshake BEFORE HTTP/WS or JoinToken!
	for _, target := range []struct {
		name string
		url  string
	}{
		{"rogue-CA MITM", "wss" + strings.TrimPrefix(mitmURL, "https") + "/ws"},
		{"forged-chain MITM", "wss" + strings.TrimPrefix(forgedURL, "https") + "/ws"},
	} {
		mitmClient, err := NewNodeClient(ClientConfig{
			HubURL:          target.url,
			NodeID:          "pinned-node",
			NodeName:        "pinned-node",
			JoinToken:       "secret-join-tok-" + tok,
			PrivateKey:      priv,
			PinnedHubFP:     srv.Fingerprint(),
			TLSCertFP:       realCAFP,
			AllowInsecureWS: false,
		})
		if err != nil {
			t.Fatalf("NewNodeClient(%s): %v", target.name, err)
		}
		if err := mitmClient.runOnce(ctx); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
			t.Fatalf("%s: expected TLS fingerprint mismatch error, got: %v", target.name, err)
		}
		if httpReached.Load() {
			t.Fatalf("%s: HTTP handler was reached — TLS pin did not abort handshake before HTTP upgrade!", target.name)
		}
		if joinTokenSeen.Load() {
			t.Fatalf("%s: JoinToken was leaked to MITM!", target.name)
		}
	}

	// 4. Same pre-pinned TLSCertFP + JoinToken against the legitimate Hub MUST enroll cleanly.
	realClient, err := NewNodeClient(ClientConfig{
		HubURL:            "wss" + strings.TrimPrefix(realURL, "https") + "/ws",
		NodeID:            "pinned-node",
		NodeName:          "pinned-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		PinnedHubFP:       srv.Fingerprint(),
		TLSCertFP:         realCAFP,
		AllowInsecureWS:   false,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(real): %v", err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = realClient.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	waitForCondition(t, 5*time.Second, realClient.Connected, "pre-pinned client connected to real Hub")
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

func TestMedium_ReverseProxyTLSBindingCompatibility(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	// Plaintext Hub Server sitting behind a TLS-terminating reverse proxy (r.TLS == nil).
	hubSrv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		AllowInsecureWS:  true,
		TrustedProxies:   []string{"127.0.0.1", "::1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hubSrv.Close()

	plainHub := httptest.NewServer(hubSrv.Handler())
	defer plainHub.Close()
	plainHubWS := "ws" + strings.TrimPrefix(plainHub.URL, "http") + "/ws"

	// TLS-terminating reverse proxy (nginx/Caddy equivalent) forwarding wss:// -> ws:// plainHub.
	proxyTLSDir := t.TempDir()
	proxyTLSCfg, proxyCAFP, proxyCertPath, err := NewAutoTLSServerConfig(proxyTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down, aErr := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if aErr != nil {
			return
		}
		defer down.CloseNow()

		upHeaders := http.Header{}
		upHeaders.Set("X-Forwarded-For", "198.51.100.77")
		up, _, dErr := websocket.Dial(r.Context(), plainHubWS, &websocket.DialOptions{HTTPHeader: upHeaders})
		if dErr != nil {
			return
		}
		defer up.CloseNow()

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
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := &http.Server{Handler: proxyHandler, TLSConfig: proxyTLSCfg}
	go func() { _ = proxySrv.ServeTLS(proxyLn, "", "") }()
	defer func() {
		_ = proxySrv.Close()
		_ = proxyLn.Close()
	}()
	proxyWSS := "wss://" + proxyLn.Addr().String() + "/ws"

	// 1. Client with explicit TLSCertFP connects through TLS-terminating reverse proxy cleanly!
	tok1, _ := hubSrv.CreateJoinToken("proxy-node-pin")
	_, priv1, _ := GenerateKeyPair()
	c1, err := NewNodeClient(ClientConfig{
		HubURL:            proxyWSS,
		NodeID:            "proxy-node-pin",
		NodeName:          "proxy-node-pin",
		JoinToken:         tok1,
		PrivateKey:        priv1,
		TLSCertFP:         proxyCAFP,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c1Ctx, c1Cancel := context.WithCancel(ctx)
	c1Done := make(chan struct{})
	go func() {
		defer close(c1Done)
		_ = c1.Run(c1Ctx)
	}()
	waitForCondition(t, 4*time.Second, c1.Connected, "pinned client connected through TLS-terminating reverse proxy")
	ev1, err := c1.EnqueueEvent(ctx, "signal", map[string]any{"via": "reverse_proxy"})
	if err != nil {
		t.Fatalf("EnqueueEvent via reverse proxy: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return c1.AckedSeq() >= ev1.Seq }, "event acked via reverse proxy")
	c1Cancel()
	<-c1Done

	// 2. Client with custom TLSCAFile also connects through TLS-terminating reverse proxy cleanly!
	tok2, _ := hubSrv.CreateJoinToken("proxy-node-ca")
	_, priv2, _ := GenerateKeyPair()
	c2, err := NewNodeClient(ClientConfig{
		HubURL:            proxyWSS,
		NodeID:            "proxy-node-ca",
		NodeName:          "proxy-node-ca",
		JoinToken:         tok2,
		PrivateKey:        priv2,
		TLSCAFile:         proxyCertPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c2Ctx, c2Cancel := context.WithCancel(ctx)
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		_ = c2.Run(c2Ctx)
	}()
	waitForCondition(t, 4*time.Second, c2.Connected, "TLSCAFile client connected through TLS-terminating reverse proxy")
	c2Cancel()
	<-c2Done

	// 3. Unpinned self-signed AllowTOFU client MUST refuse tls_binding_required=false downgrade!
	tok3, _ := hubSrv.CreateJoinToken("proxy-node-tofu")
	_, priv3, _ := GenerateKeyPair()
	c3, err := NewNodeClient(ClientConfig{
		HubURL:        proxyWSS,
		NodeID:        "proxy-node-tofu",
		NodeName:      "proxy-node-tofu",
		JoinToken:     tok3,
		PrivateKey:    priv3,
		AllowTOFU:     true,
		TLSCertFPPath: filepath.Join(t.TempDir(), "hub_tls_fp"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c3.runOnce(ctx); err == nil || !strings.Contains(err.Error(), "refusing unpinned self-signed TLS TOFU") {
		t.Fatalf("expected unpinned self-signed TOFU rejected when hub disables TLS channel binding, got: %v", err)
	}

	// 4. Verify selectHelloTLSBinding unit behavior for direct TLS, TLS-stripping downgrade, and legacy Hub.
	if b, err := selectHelloTLSBinding("ekm:abc", json.RawMessage(`{"tls_binding_required":true}`), ChallengePayload{TLSBindingRequired: true}, false); err != nil || b != "ekm:abc" {
		t.Fatalf("direct TLS binding = (%q, %v), want (ekm:abc, nil)", b, err)
	}
	if _, err := selectHelloTLSBinding("", json.RawMessage(`{"tls_binding_required":true}`), ChallengePayload{TLSBindingRequired: true}, false); err == nil {
		t.Fatal("expected TLS-stripping downgrade (empty observedBinding when TLSBindingRequired=true) to fail closed")
	}
	if b, err := selectHelloTLSBinding("ekm:legacy", json.RawMessage(`{"nonce":"n"}`), ChallengePayload{}, false); err != nil || b != "ekm:legacy" {
		t.Fatalf("legacy Hub without tls_binding_required field = (%q, %v), want (ekm:legacy, nil)", b, err)
	}

	// 5. Verify resolveClientIP honors X-Forwarded-For ONLY from TrustedProxies.
	reqTrusted := httptest.NewRequest(http.MethodGet, "/ws", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:45678"
	reqTrusted.Header.Set("X-Forwarded-For", "198.51.100.20, 127.0.0.1")
	if got := hubSrv.resolveClientIP(reqTrusted); got != "198.51.100.20" {
		t.Fatalf("resolveClientIP(trusted) = %q, want 198.51.100.20", got)
	}
	reqUntrusted := httptest.NewRequest(http.MethodGet, "/ws", nil)
	reqUntrusted.RemoteAddr = "203.0.113.99:45678"
	reqUntrusted.Header.Set("X-Forwarded-For", "198.51.100.20")
	if got := hubSrv.resolveClientIP(reqUntrusted); got != "203.0.113.99" {
		t.Fatalf("resolveClientIP(untrusted) = %q, want 203.0.113.99", got)
	}
}
