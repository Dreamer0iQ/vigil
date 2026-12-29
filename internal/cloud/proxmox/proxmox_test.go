package proxmox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/config"
	"vigil/internal/core"
)

type proxmoxRule struct {
	Pos     int    `json:"pos"`
	Type    string `json:"type"`
	Action  string `json:"action"`
	Enable  int    `json:"enable"`
	Comment string `json:"comment"`
}

type proxmoxTask struct {
	pollsLeft  int
	exitStatus string
	onDone     func()
}

type statefulProxmoxMock struct {
	mu           sync.Mutex
	wantToken    string
	dcFWEnabled  int
	qemuNode     string
	qemuLocked   bool
	qemuNICs     map[string]string
	lxcNICs      map[string]string
	lxcFWOpts    map[string]any
	lxcRules     []proxmoxRule
	tasks        map[string]*proxmoxTask
	nextTaskNum  int
	lastSnapBody map[string]any
	stopLocked   int
}

func newStatefulProxmoxMock(wantToken string) *statefulProxmoxMock {
	return &statefulProxmoxMock{
		wantToken:   wantToken,
		dcFWEnabled: 1,
		qemuNode:    "pve1",
		qemuNICs: map[string]string{
			"net0": "virtio=AA:BB:CC:DD:EE:01,bridge=vmbr0",
			"net1": "virtio=AA:BB:CC:DD:EE:02,bridge=vmbr1,firewall=1",
		},
		lxcNICs: map[string]string{
			"net0": "name=eth0,bridge=vmbr0,ip=dhcp",
		},
		lxcFWOpts: map[string]any{
			"enable":     0,
			"policy_in":  "ACCEPT",
			"policy_out": "ACCEPT",
		},
		lxcRules: []proxmoxRule{
			{Pos: 0, Type: "in", Action: "ACCEPT", Enable: 1, Comment: "allow-existing-https"},
		},
		tasks: make(map[string]*proxmoxTask),
	}
}

func (m *statefulProxmoxMock) spawnTaskLocked(node string, polls int, exitStatus string, onDone func()) string {
	m.nextTaskNum++
	upid := fmt.Sprintf("UPID:%s:0000%d:123456:qmjob:100:root@pam:", node, m.nextTaskNum)
	m.tasks[upid] = &proxmoxTask{
		pollsLeft:  polls,
		exitStatus: exitStatus,
		onDone:     onDone,
	}
	return upid
}

func (m *statefulProxmoxMock) handler(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "PVEAPIToken="+m.wantToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("bad token: " + m.wantToken))
		return
	}
	bodyBytes, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")

	m.mu.Lock()
	defer m.mu.Unlock()

	path := r.URL.Path

	// Cluster resources (for live migration lookup)
	if r.Method == http.MethodGet && path == "/api2/json/cluster/resources" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"vmid": 100, "node": m.qemuNode, "type": "qemu"},
				{"vmid": 200, "node": "pve1", "type": "lxc"},
			},
		})
		return
	}

	// Cluster firewall options
	if r.Method == http.MethodGet && path == "/api2/json/cluster/firewall/options" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"enable": m.dcFWEnabled},
		})
		return
	}

	// Task polling: /api2/json/nodes/{node}/tasks/{upid}/status
	if r.Method == http.MethodGet && strings.Contains(path, "/tasks/") && strings.HasSuffix(path, "/status") {
		idx := strings.Index(path, "/tasks/")
		encodedUPID := strings.TrimSuffix(path[idx+len("/tasks/"):], "/status")
		upid, _ := url.PathUnescape(encodedUPID)
		task, ok := m.tasks[upid]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if task.pollsLeft > 0 {
			task.pollsLeft--
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"status": "running"},
			})
			return
		}
		if task.onDone != nil {
			fn := task.onDone
			task.onDone = nil
			fn()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"status": "stopped", "exitstatus": task.exitStatus},
		})
		return
	}

	// QEMU routes (check live-migration node match!)
	if strings.Contains(path, "/qemu/100/") {
		nodePrefix := "/api2/json/nodes/" + m.qemuNode + "/qemu/100/"
		if !strings.HasPrefix(path, nodePrefix) {
			http.Error(w, `{"data":null}`, http.StatusInternalServerError)
			_, _ = w.Write([]byte("Configuration file 'nodes/pve1/qemu-server/100.conf' does not exist"))
			return
		}
		sub := strings.TrimPrefix(path, nodePrefix)
		switch {
		case r.Method == http.MethodGet && sub == "config":
			data := map[string]any{"cores": 2, "memory": 4096}
			for k, v := range m.qemuNICs {
				data[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			return
		case r.Method == http.MethodPut && sub == "config":
			var upd map[string]string
			if err := json.Unmarshal(bodyBytes, &upd); err != nil {
				http.Error(w, "bad config put", http.StatusBadRequest)
				return
			}
			for k, v := range upd {
				m.qemuNICs[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil})
			return
		case r.Method == http.MethodPost && sub == "snapshot":
			var req map[string]any
			if err := json.Unmarshal(bodyBytes, &req); err != nil {
				http.Error(w, "bad snapshot", http.StatusBadRequest)
				return
			}
			m.lastSnapBody = req
			m.qemuLocked = true
			upid := m.spawnTaskLocked(m.qemuNode, 2, "OK", func() {
				m.qemuLocked = false
			})
			_ = json.NewEncoder(w).Encode(map[string]any{"data": upid})
			return
		case r.Method == http.MethodPost && sub == "status/stop":
			if m.qemuLocked {
				m.stopLocked++
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("VM is locked (snapshot)"))
				return
			}
			upid := m.spawnTaskLocked(m.qemuNode, 1, "OK", nil)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": upid})
			return
		case r.Method == http.MethodPost && sub == "status/suspend":
			upid := m.spawnTaskLocked(m.qemuNode, 1, "OK", nil)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": upid})
			return
		}
	}

	// LXC routes: /api2/json/nodes/pve1/lxc/200/...
	lxcPrefix := "/api2/json/nodes/pve1/lxc/200/"
	if strings.HasPrefix(path, lxcPrefix) {
		sub := strings.TrimPrefix(path, lxcPrefix)
		switch {
		case r.Method == http.MethodGet && sub == "config":
			data := map[string]any{"hostname": "ct200"}
			for k, v := range m.lxcNICs {
				data[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			return
		case r.Method == http.MethodPut && sub == "config":
			var upd map[string]string
			_ = json.Unmarshal(bodyBytes, &upd)
			for k, v := range upd {
				m.lxcNICs[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil})
			return
		case r.Method == http.MethodGet && sub == "firewall/options":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": m.lxcFWOpts})
			return
		case r.Method == http.MethodPut && sub == "firewall/options":
			var upd map[string]any
			_ = json.Unmarshal(bodyBytes, &upd)
			for k, v := range upd {
				m.lxcFWOpts[k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil})
			return
		case r.Method == http.MethodGet && sub == "firewall/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": m.lxcRules})
			return
		case r.Method == http.MethodPost && sub == "firewall/rules":
			var rule proxmoxRule
			if err := json.Unmarshal(bodyBytes, &rule); err != nil {
				http.Error(w, "bad rule", http.StatusBadRequest)
				return
			}
			// Insert at pos 0, shifting existing rules down.
			newRules := make([]proxmoxRule, 0, len(m.lxcRules)+1)
			rule.Pos = 0
			newRules = append(newRules, rule)
			for i, existing := range m.lxcRules {
				existing.Pos = i + 1
				newRules = append(newRules, existing)
			}
			m.lxcRules = newRules
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil})
			return
		case r.Method == http.MethodDelete && strings.HasPrefix(sub, "firewall/rules/"):
			posStr := strings.TrimPrefix(sub, "firewall/rules/")
			pos, err := strconv.Atoi(posStr)
			if err != nil || pos < 0 || pos >= len(m.lxcRules) {
				http.NotFound(w, r)
				return
			}
			m.lxcRules = append(m.lxcRules[:pos], m.lxcRules[pos+1:]...)
			for i := range m.lxcRules {
				m.lxcRules[i].Pos = i
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil})
			return
		case r.Method == http.MethodPost && sub == "snapshot":
			var req map[string]any
			_ = json.Unmarshal(bodyBytes, &req)
			m.lastSnapBody = req
			upid := m.spawnTaskLocked("pve1", 0, "OK", nil)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": upid})
			return
		case r.Method == http.MethodPost && sub == "status/stop":
			upid := m.spawnTaskLocked("pve1", 0, "OK", nil)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": upid})
			return
		}
	}

	http.NotFound(w, r)
}

func TestProxmoxStatefulTLSLinkDownLXCUnlockPollingAndMigration(t *testing.T) {
	const token = "root@pam!vigil=deadbeef-secret"
	mock := newStatefulProxmoxMock(token)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(mock.handler))
	defer tlsSrv.Close()

	leafCert := tlsSrv.Certificate()
	caFile := filepath.Join(t.TempDir(), "pve-root-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafCert.Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatalf("write CA pem: %v", err)
	}
	fpSum := sha256.Sum256(leafCert.Raw)
	certFP := "sha256:" + hex.EncodeToString(fpSum[:])

	ctx := context.Background()
	qemuNode := core.NodeInfo{ID: "vm100", Name: "db/1;evil\nname", CloudInstanceID: "pve1/qemu/100"}

	// 1. Self-signed TLS without TLSCAFile or TLSCertFP MUST fail x509 verification!
	ctrlNoTLS, err := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: token,
		Endpoint: tlsSrv.URL,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := ctrlNoTLS.PowerOff(ctx, qemuNode); err == nil {
		t.Fatal("expected self-signed Proxmox TLS without TLSCAFile/TLSCertFP to fail x509")
	}

	// 2. Wrong TLSCertFP MUST fail closed!
	ctrlBadPin, err := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  token,
		Endpoint:  tlsSrv.URL,
		TLSCertFP: strings.Repeat("00", 32),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := ctrlBadPin.PowerOff(ctx, qemuNode); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fingerprint mismatch error, got: %v", err)
	}

	// 3. Valid TLSCertFP pin + PVEAPIToken= prefix + trailing /api2/json MUST succeed!
	ctrlPin, err := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  "  PVEAPIToken=" + token + "\n",
		Endpoint:  tlsSrv.URL + "/api2/json/",
		TLSCertFP: certFP,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctrlPin.pollInitial = 5 * time.Millisecond
	ctrlPin.retryBaseBackoff = 5 * time.Millisecond
	if err := ctrlPin.Suspend(ctx, qemuNode); err != nil {
		t.Fatalf("Proxmox Suspend(qemu) with cert pin failed: %v", err)
	}

	// 4. Valid TLSCAFile: QEMU FirewallLock sets link_down=1 on all net<N>, Unlock restores link_down=0.
	ctrlCA, err := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  token,
		Endpoint:  tlsSrv.URL,
		TLSCAFile: caFile,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctrlCA.pollInitial = 5 * time.Millisecond
	ctrlCA.retryBaseBackoff = 5 * time.Millisecond

	snapJSON, err := ctrlCA.FirewallLockWithSnapshot(ctx, qemuNode)
	if err != nil {
		t.Fatalf("Proxmox QEMU FirewallLock: %v", err)
	}
	mock.mu.Lock()
	for _, nic := range []string{"net0", "net1"} {
		if !strings.Contains(mock.qemuNICs[nic], "link_down=1") {
			mock.mu.Unlock()
			t.Fatalf("expected %s to contain link_down=1, got %q", nic, mock.qemuNICs[nic])
		}
	}
	mock.mu.Unlock()

	if err := ctrlCA.FirewallUnlock(ctx, "pve1/qemu/100", snapJSON); err != nil {
		t.Fatalf("Proxmox QEMU FirewallUnlock: %v", err)
	}
	mock.mu.Lock()
	for _, nic := range []string{"net0", "net1"} {
		if !strings.Contains(mock.qemuNICs[nic], "link_down=0") {
			mock.mu.Unlock()
			t.Fatalf("expected %s restored to link_down=0, got %q", nic, mock.qemuNICs[nic])
		}
	}
	mock.mu.Unlock()

	// 5. QEMU Snapshot sets vmstate=1, random suffix, sanitized description, and polls UPID
	//    so immediate PowerOff does NOT hit 500 VM is locked (snapshot)!
	snapRef, err := ctrlCA.Snapshot(ctx, qemuNode)
	if err != nil || !strings.Contains(snapRef, "UPID:") {
		t.Fatalf("Proxmox QEMU Snapshot = (%q, %v)", snapRef, err)
	}
	mock.mu.Lock()
	if mock.lastSnapBody["vmstate"] != float64(1) {
		mock.mu.Unlock()
		t.Fatalf("expected vmstate=1 on QEMU snapshot, got %#v", mock.lastSnapBody["vmstate"])
	}
	snapName, _ := mock.lastSnapBody["snapname"].(string)
	if len(strings.Split(snapName, "-")) != 3 {
		mock.mu.Unlock()
		t.Fatalf("expected vigil-<unix>-<rand> snapname, got %q", snapName)
	}
	desc, _ := mock.lastSnapBody["description"].(string)
	if strings.ContainsAny(desc, "\n;") {
		mock.mu.Unlock()
		t.Fatalf("unsanitized snapshot description: %q", desc)
	}
	mock.mu.Unlock()

	if err := ctrlCA.PowerOff(ctx, qemuNode); err != nil {
		t.Fatalf("Proxmox QEMU PowerOff after polled Snapshot failed: %v", err)
	}
	mock.mu.Lock()
	if mock.stopLocked != 0 {
		mock.mu.Unlock()
		t.Fatalf("expected 0 locked-VM 500s after UPID polling, got %d", mock.stopLocked)
	}
	mock.mu.Unlock()

	// 6. Live migration fallback: VM 100 moved from pve1 -> pve2.
	mock.mu.Lock()
	mock.qemuNode = "pve2"
	mock.mu.Unlock()
	if err := ctrlCA.PowerOff(ctx, qemuNode); err != nil {
		t.Fatalf("Proxmox PowerOff after live migration pve1->pve2 failed: %v", err)
	}

	// 7. LXC: Suspend returns ErrUnsupported; FirewallLock checks datacenter firewall, sets firewall=1 on net0,
	//    inserts pos:0 IN DROP & OUT DROP; FirewallUnlock removes Vigil rules and restores options/NICs.
	lxcNode := core.NodeInfo{ID: "ct200", Name: "app-ct", CloudInstanceID: "pve1/lxc/200"}
	if err := ctrlCA.Suspend(ctx, lxcNode); !errors.Is(err, common.ErrUnsupported) {
		t.Fatalf("Proxmox LXC Suspend err = %v, want ErrUnsupported", err)
	}
	mock.mu.Lock()
	mock.dcFWEnabled = 0
	mock.mu.Unlock()
	if err := ctrlCA.FirewallLock(ctx, lxcNode); err == nil || !strings.Contains(err.Error(), "datacenter firewall is disabled") {
		t.Fatalf("expected LXC FirewallLock to fail when datacenter firewall disabled, got: %v", err)
	}

	mock.mu.Lock()
	mock.dcFWEnabled = 1
	mock.mu.Unlock()
	lxcSnap, err := ctrlCA.FirewallLockWithSnapshot(ctx, lxcNode)
	if err != nil {
		t.Fatalf("Proxmox LXC FirewallLock: %v", err)
	}
	mock.mu.Lock()
	if !strings.Contains(mock.lxcNICs["net0"], "firewall=1") {
		mock.mu.Unlock()
		t.Fatalf("expected LXC net0 to have firewall=1, got %q", mock.lxcNICs["net0"])
	}
	if len(mock.lxcRules) != 3 || mock.lxcRules[0].Action != "DROP" || mock.lxcRules[0].Type != "in" ||
		mock.lxcRules[1].Action != "DROP" || mock.lxcRules[1].Type != "out" {
		mock.mu.Unlock()
		t.Fatalf("expected top-priority pos:0 IN DROP & OUT DROP rules, got %+v", mock.lxcRules)
	}
	mock.mu.Unlock()

	// LXC Snapshot must NOT set vmstate.
	if _, err := ctrlCA.Snapshot(ctx, lxcNode); err != nil {
		t.Fatalf("Proxmox LXC Snapshot: %v", err)
	}
	mock.mu.Lock()
	if _, hasVMState := mock.lastSnapBody["vmstate"]; hasVMState {
		mock.mu.Unlock()
		t.Fatalf("LXC snapshot must NOT include vmstate, got %#v", mock.lastSnapBody)
	}
	mock.mu.Unlock()

	if err := ctrlCA.FirewallUnlock(ctx, "pve1/lxc/200", lxcSnap); err != nil {
		t.Fatalf("Proxmox LXC FirewallUnlock: %v", err)
	}
	mock.mu.Lock()
	if len(mock.lxcRules) != 1 || mock.lxcRules[0].Comment != "allow-existing-https" {
		mock.mu.Unlock()
		t.Fatalf("LXC FirewallUnlock left unexpected rules: %+v", mock.lxcRules)
	}
	if strings.Contains(mock.lxcNICs["net0"], "firewall=1") {
		mock.mu.Unlock()
		t.Fatalf("LXC FirewallUnlock did not restore original net0: %q", mock.lxcNICs["net0"])
	}
	mock.mu.Unlock()
}

func TestProxmox500LockedRetryTaskFailureAndRespStatusError(t *testing.T) {
	const token = "root@pam!vigil=secret"

	// 1. Transient HTTP 500 "VM is locked" retries and succeeds; task exitstatus != "OK" fails.
	var stopHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/status/stop"):
			if stopHits.Add(1) < 3 {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("VM is locked (snapshot)"))
				return
			}
			_, _ = w.Write([]byte(`{"data":"UPID:pve1:ok-task"}`))
		case strings.Contains(r.URL.Path, "UPID:pve1:ok-task"):
			_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			_, _ = w.Write([]byte(`{"data":"UPID:pve1:fail-task"}`))
		case strings.Contains(r.URL.Path, "UPID:pve1:fail-task"):
			_, _ = w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"TASK ERROR: storage does not support snapshots"}}`))
		case strings.HasSuffix(r.URL.Path, "/empty500"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctrl, err := New(config.CloudConfig{Provider: "proxmox", APIToken: token, Endpoint: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctrl.retryBaseBackoff = 5 * time.Millisecond
	ctrl.pollInitial = 5 * time.Millisecond
	node := core.NodeInfo{ID: "vm100", CloudInstanceID: "pve1/qemu/100"}

	if err := ctrl.PowerOff(context.Background(), node); err != nil {
		t.Fatalf("expected PowerOff to recover after transient 500 VM locked, got: %v", err)
	}
	if stopHits.Load() != 3 {
		t.Fatalf("stopHits = %d, want 3", stopHits.Load())
	}

	if _, err := ctrl.Snapshot(context.Background(), node); err == nil || !strings.Contains(err.Error(), "storage does not support snapshots") {
		t.Fatalf("expected Snapshot to fail on non-OK UPID exitstatus, got: %v", err)
	}

	// Proxmox error formatting must include resp.Status even when body is empty.
	_, err = ctrl.doJSON(context.Background(), http.MethodPost, "/empty500", nil)
	if err == nil || !strings.Contains(err.Error(), "500 Internal Server Error") {
		t.Fatalf("expected resp.Status in Proxmox error, got: %v", err)
	}
}

func TestProxmoxStrictValidation(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":"ok"}`))
	}))
	defer srv.Close()

	ctrl, err := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: "root@pam!vigil=secret",
		Endpoint: srv.URL,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	for _, bad := range []string{
		"../evil/qemu/100",
		"../100",
		"./100",
		"pve1/qemu/100?x=1",
		"pve1/qemu/abc",
		"pve1;id/qemu/100",
		"pve1/unknown/100",
		"pve 1/qemu/100",
		"pve1/qemu/-100",
	} {
		if err := ctrl.PowerOff(ctx, core.NodeInfo{ID: "n", CloudInstanceID: bad}); err == nil {
			t.Fatalf("expected proxmox target %q rejected", bad)
		}
	}
	if calls != 0 {
		t.Fatalf("invalid proxmox targets triggered %d HTTP calls, want 0", calls)
	}

	// Valid LXC PowerOff and shorthand 2-part QEMU Suspend must succeed.
	if err := ctrl.PowerOff(ctx, core.NodeInfo{ID: "n", CloudInstanceID: "pve-node_1.local/lxc/205"}); err != nil {
		t.Fatalf("valid lxc target failed: %v", err)
	}
	if err := ctrl.Suspend(ctx, core.NodeInfo{ID: "n", CloudInstanceID: "pve1/105"}); err != nil {
		t.Fatalf("valid shorthand target failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("valid proxmox calls = %d, want 2", calls)
	}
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

	px, err := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: token,
		Endpoint: srv.URL,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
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
	var snap lockSnapshot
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
