package cloud

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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

	"vigil/internal/config"
	"vigil/internal/core"
)

func generateTestCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil && parentKey != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert, key, der
}

func certSHA256FP(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestHigh1CloudPinOnlyTLSRejectsNonLeafAndInvalidDates(t *testing.T) {
	now := time.Now().UTC()
	victimCert, _, victimDER := generateTestCert(t, "victim-pve", false, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	attackerCert, attackerKey, attackerDER := generateTestCert(t, "attacker-mitm", false, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	expiredCert, _, expiredDER := generateTestCert(t, "expired-pve", false, nil, nil, now.Add(-48*time.Hour), now.Add(-time.Hour))
	futureCert, _, futureDER := generateTestCert(t, "future-pve", false, nil, nil, now.Add(2*time.Hour), now.Add(24*time.Hour))

	victimFPBytes, err := parseSHA256Fingerprint(certSHA256FP(victimDER))
	if err != nil {
		t.Fatalf("parseSHA256Fingerprint: %v", err)
	}

	// Unit checks on verifyCloudCertPin:
	// 1. [attackerLeaf, victimPinnedCert] MUST be rejected (non-leaf pin smuggling).
	if err := verifyCloudCertPin([]*x509.Certificate{attackerCert, victimCert}, victimFPBytes, now); err == nil {
		t.Fatal("verifyCloudCertPin accepted pinned cert at PeerCertificates[1] with attacker leaf!")
	}
	// 2. Expired leaf matching pin MUST be rejected.
	expiredFP, _ := parseSHA256Fingerprint(certSHA256FP(expiredDER))
	if err := verifyCloudCertPin([]*x509.Certificate{expiredCert}, expiredFP, now); err == nil {
		t.Fatal("verifyCloudCertPin accepted expired leaf certificate")
	}
	// 3. Not-yet-valid leaf matching pin MUST be rejected.
	futureFP, _ := parseSHA256Fingerprint(certSHA256FP(futureDER))
	if err := verifyCloudCertPin([]*x509.Certificate{futureCert}, futureFP, now); err == nil {
		t.Fatal("verifyCloudCertPin accepted not-yet-valid leaf certificate")
	}
	// 4. Valid leaf matching pin MUST succeed.
	if err := verifyCloudCertPin([]*x509.Certificate{victimCert}, victimFPBytes, now); err != nil {
		t.Fatalf("verifyCloudCertPin rejected valid pinned leaf: %v", err)
	}

	// Live TLS handshake test: MITM presents [attackerLeaf, victimPinnedCert] in pin-only mode.
	mitmSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	mitmSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{attackerDER, victimDER},
				PrivateKey:  attackerKey,
			},
		},
	}
	mitmSrv.StartTLS()
	defer mitmSrv.Close()

	ctrlMITM := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: mitmSrv.URL,
		TLSCertFP:  certSHA256FP(victimDER),
	})
	if err := ctrlMITM.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("pin-only mode failed to reject MITM chain [attackerLeaf, victimCert]: got %v", err)
	}

	// CA + optional leaf pin mode: verify normal RootCAs validation AND strict leaf pin.
	caCert, caKey, caDER := generateTestCert(t, "test-ca", true, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	_, leafKey, leafDER := generateTestCert(t, "ca-leaf", false, caCert, caKey, now.Add(-time.Hour), now.Add(24*time.Hour))

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	caSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	caSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{leafDER, caDER},
				PrivateKey:  leafKey,
			},
		},
	}
	caSrv.StartTLS()
	defer caSrv.Close()

	// CA + matching leaf pin succeeds.
	ctrlCAAndLeaf := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: caSrv.URL,
		TLSCAFile:  caFile,
		TLSCertFP:  certSHA256FP(leafDER),
	})
	if err := ctrlCAAndLeaf.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err != nil {
		t.Fatalf("CA + matching leaf pin failed: %v", err)
	}

	// CA + non-leaf (CA) fingerprint MUST fail because pin checks leaf strictly.
	ctrlCAWithCAPin := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: caSrv.URL,
		TLSCAFile:  caFile,
		TLSCertFP:  certSHA256FP(caDER),
	})
	if err := ctrlCAWithCAPin.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("CA + non-leaf CA pin should fail leaf pin check, got: %v", err)
	}
}

func TestHigh14HetznerSafeOrderingPartialSnapshotAndLabelQuotaUnlock(t *testing.T) {
	const secret = "hetzner-v042-secret"
	ctx := context.Background()

	// 1. Safe ordering when < 5 firewalls: vigil-lock-<id> MUST be created/applied FIRST
	//    before any existing firewall is detached so the server is NEVER left firewall-less.
	t.Run("apply_lock_first_never_zero_firewalls", func(t *testing.T) {
		mock := newStatefulHetznerMock(12345, secret)
		// Remove label-selected firewall so we can assert attached server-applied FW count is NEVER 0.
		delete(mock.firewalls, 101)

		var mu sync.Mutex
		var minFWCount = 999
		var events []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				mu.Lock()
				events = append(events, r.URL.Path)
				mu.Unlock()
			}
			mock.handler(w, r)
			mock.mu.Lock()
			cnt := mock.countServerFirewallsLocked(12345)
			mock.mu.Unlock()
			mu.Lock()
			if cnt < minFWCount {
				minFWCount = cnt
			}
			mu.Unlock()
		}))
		defer srv.Close()

		hc := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv.URL}).(*hetznerController)
		hc.pollInitial = 2 * time.Millisecond
		hc.retryBaseBackoff = 2 * time.Millisecond

		if _, err := hc.FirewallLockWithSnapshot(ctx, core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err != nil {
			t.Fatalf("FirewallLockWithSnapshot: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if minFWCount < 1 {
			t.Fatalf("server dropped to %d firewalls during lock (must never be firewall-less)", minFWCount)
		}
		if len(events) == 0 || events[0] != "/firewalls" {
			t.Fatalf("expected POST /firewalls first before detaching old firewalls, got order: %v", events)
		}
	})

	// 2. Partial failure AFTER mutation MUST persist partial snapshot into lastSnapshots AND
	//    return serialized partial snapshot JSON alongside error so FirewallUnlock recovers cleanly.
	t.Run("partial_failure_preserves_snapshot_for_unlock", func(t *testing.T) {
		mock := newStatefulHetznerMock(12345, secret)
		var detachCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/remove_from_resources") {
				if detachCalls.Add(1) == 2 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":{"code":"invalid_input","message":"simulated mid-lock failure"}}`))
					return
				}
			}
			mock.handler(w, r)
		}))
		defer srv.Close()

		hc := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv.URL}).(*hetznerController)
		hc.pollInitial = 2 * time.Millisecond
		hc.retryBaseBackoff = 2 * time.Millisecond

		partialSnapJSON, err := hc.FirewallLockWithSnapshot(ctx, core.NodeInfo{ID: "n1", CloudInstanceID: "12345"})
		if err == nil {
			t.Fatal("expected partial failure error on 2nd firewall detach")
		}
		if partialSnapJSON == "" {
			t.Fatal("expected non-empty partial snapshot JSON returned alongside error")
		}
		if cached := hc.LastLockSnapshot("12345"); cached != partialSnapJSON {
			t.Fatalf("LastLockSnapshot(\"12345\") = %q, want %q", cached, partialSnapJSON)
		}
		var snap hetznerLockSnapshot
		if err := json.Unmarshal([]byte(partialSnapJSON), &snap); err != nil {
			t.Fatalf("unmarshal partial snapshot: %v", err)
		}
		if snap.LockFirewallID == 0 || len(snap.DetachedFirewallIDs) != 1 {
			t.Fatalf("partial snapshot missing mutated state: %+v", snap)
		}

		// Recovery via FirewallUnlock using cached snapshot (empty snapshotJSON arg) restores everything!
		// Allow remove_from_resources to succeed during unlock (detachCalls is now >= 3).
		if err := hc.FirewallUnlock(ctx, "12345", ""); err != nil {
			t.Fatalf("FirewallUnlock recovery from partial snapshot failed: %v", err)
		}
		mock.mu.Lock()
		defer mock.mu.Unlock()
		if !mock.firewalls[42].serverIDs[12345] || !mock.firewalls[99].serverIDs[12345] {
			t.Fatal("FirewallUnlock failed to restore originally attached firewalls after partial failure")
		}
		if _, exists := mock.firewalls[snap.LockFirewallID]; exists {
			t.Fatal("FirewallUnlock failed to clean up vigil-lock firewall after partial failure")
		}
	})

	// 3. 5-firewall slot limit with LabelSelectedFirewalls during FirewallLock -> FirewallUnlock.
	//    Server has 4 server-applied firewalls + 1 label-selected firewall = 5 total slots.
	t.Run("label_selected_firewalls_counted_in_5_slot_quota", func(t *testing.T) {
		mock := newStatefulHetznerMock(33333, secret)
		mock.firewalls = map[int64]*statefulHetznerFirewall{
			1: {id: 1, name: "fw1", serverIDs: map[int64]bool{33333: true}},
			2: {id: 2, name: "fw2", serverIDs: map[int64]bool{33333: true}},
			3: {id: 3, name: "fw3", serverIDs: map[int64]bool{33333: true}},
			4: {id: 4, name: "fw4", serverIDs: map[int64]bool{33333: true}},
			5: {id: 5, name: "fw-label", serverIDs: map[int64]bool{}, hasLabel: true, labelMatch: true},
		}
		mock.privateNets = map[int64]bool{}

		// Wrap mock.handler to strictly enforce Hetzner's real 5-firewall quota INCLUDING label-selected firewalls!
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/apply_to_resources") {
				mock.mu.Lock()
				totalAttached := 0
				for _, fw := range mock.firewalls {
					if fw.serverIDs[33333] || fw.labelMatch {
						totalAttached++
					}
				}
				mock.mu.Unlock()
				if totalAttached >= hetznerMaxFirewallsPerSrv {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"error":{"code":"firewall_resource_limit_exceeded"}}`))
					return
				}
			}
			mock.handler(w, r)
		}))
		defer srv.Close()

		hc := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv.URL}).(*hetznerController)
		hc.pollInitial = 2 * time.Millisecond
		hc.retryBaseBackoff = 2 * time.Millisecond

		snapJSON, err := hc.FirewallLockWithSnapshot(ctx, core.NodeInfo{ID: "n-lbl", CloudInstanceID: "33333"})
		if err != nil {
			t.Fatalf("FirewallLockWithSnapshot (4 server + 1 label): %v", err)
		}
		var snap hetznerLockSnapshot
		if err := json.Unmarshal([]byte(snapJSON), &snap); err != nil {
			t.Fatalf("unmarshal snapshot: %v", err)
		}
		if len(snap.LabelSelectedFirewalls) != 1 || len(snap.DetachedFirewallIDs) != 4 {
			t.Fatalf("unexpected snapshot: %+v", snap)
		}
		if err := hc.FirewallUnlock(ctx, "33333", snapJSON); err != nil {
			t.Fatalf("FirewallUnlock (4 server + 1 label) hit quota error: %v", err)
		}
		mock.mu.Lock()
		defer mock.mu.Unlock()
		if got := mock.countServerFirewallsLocked(33333); got != 4 {
			t.Fatalf("restored server-applied firewalls = %d, want 4", got)
		}
	})
}

func TestHigh14ProxmoxLXCPartialFailurePreservesSnapshotAndUnlocks(t *testing.T) {
	const token = "root@pam!vigil=lxc-partial-secret"
	ctx := context.Background()
	mock := newStatefulProxmoxMock(token)

	var rulePostHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/lxc/200/firewall/rules") {
			if rulePostHits.Add(1) == 2 {
				// Fail inserting the 2nd rule (vigil-lock-in) AFTER NICs, options, and 1st rule mutated!
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":"simulated rule 2 failure"}`))
				return
			}
		}
		mock.handler(w, r)
	}))
	defer srv.Close()

	px := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: token,
		Endpoint: srv.URL,
	}).(*proxmoxController)
	px.pollInitial = 2 * time.Millisecond
	px.retryBaseBackoff = 2 * time.Millisecond

	lxcNode := core.NodeInfo{ID: "ct200", Name: "app-ct", CloudInstanceID: "pve1/lxc/200"}
	partialSnap, err := px.FirewallLockWithSnapshot(ctx, lxcNode)
	if err == nil {
		t.Fatal("expected error when 2nd LXC rule insertion fails")
	}
	if partialSnap == "" {
		t.Fatal("expected non-empty partial snapshot JSON returned on post-mutation LXC failure")
	}
	if cached := px.LastLockSnapshot("pve1/lxc/200"); cached != partialSnap {
		t.Fatalf("LastLockSnapshot(\"pve1/lxc/200\") = %q, want %q", cached, partialSnap)
	}
	var snap proxmoxLockSnapshot
	if err := json.Unmarshal([]byte(partialSnap), &snap); err != nil {
		t.Fatalf("unmarshal partial LXC snapshot: %v", err)
	}
	if len(snap.PrevNICs) != 1 || len(snap.PrevFWOptions) == 0 || len(snap.AddedRuleComments) != 1 || snap.AddedRuleComments[0] != "vigil-lock-out" {
		t.Fatalf("unexpected partial LXC snapshot contents: %+v", snap)
	}

	// FirewallUnlock using stored partial snapshot MUST remove vigil-lock-out and restore options + NICs.
	if err := px.FirewallUnlock(ctx, "pve1/lxc/200", ""); err != nil {
		t.Fatalf("FirewallUnlock recovery after partial LXC lock failed: %v", err)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.lxcRules) != 1 || mock.lxcRules[0].Comment != "allow-existing-https" {
		t.Fatalf("expected vigil-lock-out removed, got rules: %+v", mock.lxcRules)
	}
	if strings.Contains(mock.lxcNICs["net0"], "firewall=1") {
		t.Fatalf("expected original net0 restored, got %q", mock.lxcNICs["net0"])
	}
	if mock.lxcFWOpts["policy_in"] != "ACCEPT" || mock.lxcFWOpts["policy_out"] != "ACCEPT" {
		t.Fatalf("expected original LXC firewall options restored, got %+v", mock.lxcFWOpts)
	}
}

func TestHigh14WebhookDeterministicIdempotencyKeyAcrossRetries(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		if hits.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("try again"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	ctrl := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: srv.URL + "/kill",
		WebhookHeaders: map[string]string{
			"Idempotency-Key": "spoofed-by-user",
		},
	}).(*webhookController)
	ctrl.retryBaseBackoff = 2 * time.Millisecond

	if err := ctrl.PowerOff(context.Background(), core.NodeInfo{ID: "n1", Name: "edge-1"}); err != nil {
		t.Fatalf("PowerOff retry failed: %v", err)
	}
	mu.Lock()
	if len(keys) != 3 {
		mu.Unlock()
		t.Fatalf("expected 3 attempts, got %d (%v)", len(keys), keys)
	}
	firstKey := keys[0]
	if firstKey == "" || firstKey == "spoofed-by-user" || !strings.HasPrefix(firstKey, "vigil-") {
		mu.Unlock()
		t.Fatalf("unexpected Idempotency-Key: %q", firstKey)
	}
	if keys[1] != firstKey || keys[2] != firstKey {
		mu.Unlock()
		t.Fatalf("Idempotency-Key changed across retries: %v", keys)
	}
	mu.Unlock()

	// A subsequent distinct invocation should carry a fresh key.
	time.Sleep(time.Millisecond)
	if err := ctrl.PowerOff(context.Background(), core.NodeInfo{ID: "n1", Name: "edge-1"}); err != nil {
		t.Fatalf("second PowerOff failed: %v", err)
	}
	mu.Lock()
	lastKey := keys[len(keys)-1]
	mu.Unlock()
	if lastKey == firstKey || lastKey == "" {
		t.Fatalf("expected distinct Idempotency-Key on new invocation, got %q vs %q", lastKey, firstKey)
	}
}
