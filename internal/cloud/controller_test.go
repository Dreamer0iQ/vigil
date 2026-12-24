package cloud

import (
	"context"
	"crypto/hmac"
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

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

func TestNoopController(t *testing.T) {
	c := New(config.CloudConfig{})
	if c.ProviderName() != "none" {
		t.Fatalf("ProviderName() = %q, want none", c.ProviderName())
	}
	node := core.NodeInfo{ID: "n1", Name: "node-1"}
	ctx := context.Background()
	if !errors.Is(c.FirewallLock(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from FirewallLock")
	}
	if _, err := c.Snapshot(ctx, node); !errors.Is(err, ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from Snapshot")
	}
	if !errors.Is(c.PowerOff(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from PowerOff")
	}
	if !errors.Is(c.Suspend(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from Suspend")
	}
}

type statefulHetznerFirewall struct {
	id         int64
	name       string
	rules      []map[string]any
	serverIDs  map[int64]bool
	hasLabel   bool
	labelMatch bool
}

type statefulHetznerAction struct {
	id          int64
	pollsLeft   int
	finalStatus string
	errCode     string
	errMsg      string
	onComplete  func()
}

type statefulHetznerMock struct {
	mu           sync.Mutex
	serverID     int64
	locked       bool
	poweredOff   bool
	firewalls    map[int64]*statefulHetznerFirewall
	privateNets  map[int64]bool
	actions      map[int64]*statefulHetznerAction
	nextFWID     int64
	nextActionID int64
	createCalls  int
	poweroffHits int
	locked423s   int
	wantToken    string
}

func newStatefulHetznerMock(serverID int64, wantToken string) *statefulHetznerMock {
	return &statefulHetznerMock{
		serverID: serverID,
		firewalls: map[int64]*statefulHetznerFirewall{
			42: {
				id:        42,
				name:      "prod-web",
				serverIDs: map[int64]bool{serverID: true, 99999: true},
			},
			99: {
				id:        99,
				name:      "ssh-bastion",
				serverIDs: map[int64]bool{serverID: true},
			},
			101: {
				id:         101,
				name:       "env-prod-label",
				serverIDs:  map[int64]bool{},
				hasLabel:   true,
				labelMatch: true,
			},
		},
		privateNets:  map[int64]bool{500: true},
		actions:      make(map[int64]*statefulHetznerAction),
		nextFWID:     700,
		nextActionID: 1000,
		wantToken:    wantToken,
	}
}

func (m *statefulHetznerMock) newActionLocked(polls int, finalStatus, errCode, errMsg string, onComplete func()) hetznerAction {
	m.nextActionID++
	id := m.nextActionID
	status := "running"
	if polls <= 0 {
		status = finalStatus
		if onComplete != nil {
			onComplete()
		}
	}
	m.actions[id] = &statefulHetznerAction{
		id:          id,
		pollsLeft:   polls,
		finalStatus: finalStatus,
		errCode:     errCode,
		errMsg:      errMsg,
		onComplete:  onComplete,
	}
	return hetznerAction{ID: id, Status: status}
}

func (m *statefulHetznerMock) handler(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+m.wantToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid token: " + m.wantToken))
		return
	}
	bodyBytes, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")

	m.mu.Lock()
	defer m.mu.Unlock()

	srvPrefix := fmt.Sprintf("/servers/%d", m.serverID)

	// GET /actions/{id}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/actions/") {
		idStr := strings.TrimPrefix(r.URL.Path, "/actions/")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			http.Error(w, "bad action id", http.StatusBadRequest)
			return
		}
		act, ok := m.actions[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		status := "running"
		if act.pollsLeft > 0 {
			act.pollsLeft--
		}
		if act.pollsLeft == 0 {
			status = act.finalStatus
			if act.onComplete != nil {
				fn := act.onComplete
				act.onComplete = nil
				fn()
			}
		}
		resp := map[string]any{
			"action": map[string]any{
				"id":     act.id,
				"status": status,
			},
		}
		if status == "error" {
			resp["action"].(map[string]any)["error"] = map[string]any{
				"code":    act.errCode,
				"message": act.errMsg,
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	// GET /servers/{id}
	if r.Method == http.MethodGet && r.URL.Path == srvPrefix {
		var attached []map[string]any
		for _, fw := range m.firewalls {
			if fw.serverIDs[m.serverID] || fw.labelMatch {
				attached = append(attached, map[string]any{"id": fw.id, "status": "applied"})
			}
		}
		var priv []map[string]any
		for netID, ok := range m.privateNets {
			if ok {
				priv = append(priv, map[string]any{"network": netID, "ip": "10.0.0.2"})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"server": map[string]any{
				"id":          m.serverID,
				"public_net":  map[string]any{"firewalls": attached},
				"private_net": priv,
			},
		})
		return
	}

	// POST /servers/{id}/actions/detach_from_network
	if r.Method == http.MethodPost && r.URL.Path == srvPrefix+"/actions/detach_from_network" {
		var req struct {
			Network int64 `json:"network"`
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil || req.Network <= 0 {
			http.Error(w, "invalid network", http.StatusBadRequest)
			return
		}
		delete(m.privateNets, req.Network)
		act := m.newActionLocked(1, "success", "", "", nil)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"action": act})
		return
	}

	// POST /servers/{id}/actions/attach_to_network
	if r.Method == http.MethodPost && r.URL.Path == srvPrefix+"/actions/attach_to_network" {
		var req struct {
			Network int64 `json:"network"`
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil || req.Network <= 0 {
			http.Error(w, "invalid network", http.StatusBadRequest)
			return
		}
		m.privateNets[req.Network] = true
		act := m.newActionLocked(0, "success", "", "", nil)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"action": act})
		return
	}

	// POST /servers/{id}/actions/create_image
	if r.Method == http.MethodPost && r.URL.Path == srvPrefix+"/actions/create_image" {
		var req struct {
			Type        string `json:"type"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil || req.Type != "snapshot" || req.Description == "" {
			http.Error(w, "invalid create_image body", http.StatusBadRequest)
			return
		}
		m.locked = true
		act := m.newActionLocked(2, "success", "", "", func() {
			m.locked = false
		})
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"image":  map[string]any{"id": 987654},
			"action": act,
		})
		return
	}

	// POST /servers/{id}/actions/poweroff
	if r.Method == http.MethodPost && r.URL.Path == srvPrefix+"/actions/poweroff" {
		m.poweroffHits++
		if m.locked {
			m.locked423s++
			// Release lock after simulating a transient 423 on retry test.
			w.WriteHeader(http.StatusLocked)
			_, _ = w.Write([]byte(`{"error":{"code":"locked","message":"server is locked by snapshot"}}`))
			return
		}
		act := m.newActionLocked(1, "success", "", "", func() {
			m.poweredOff = true
		})
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"action": act})
		return
	}

	// GET /firewalls?name=...
	if r.Method == http.MethodGet && r.URL.Path == "/firewalls" {
		nameFilter := r.URL.Query().Get("name")
		var out []map[string]any
		for _, fw := range m.firewalls {
			if nameFilter == "" || fw.name == nameFilter {
				out = append(out, m.encodeFWLocked(fw))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"firewalls": out})
		return
	}

	// POST /firewalls
	if r.Method == http.MethodPost && r.URL.Path == "/firewalls" {
		var req struct {
			Name    string           `json:"name"`
			Rules   []map[string]any `json:"rules"`
			ApplyTo []struct {
				Type   string `json:"type"`
				Server *struct {
					ID int64 `json:"id"`
				} `json:"server"`
			} `json:"apply_to"`
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil || req.Name == "" {
			http.Error(w, "invalid firewall body", http.StatusBadRequest)
			return
		}
		for _, existing := range m.firewalls {
			if existing.name == req.Name {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"uniqueness_error","message":"firewall name already used"}}`))
				return
			}
		}
		m.createCalls++
		m.nextFWID++
		fw := &statefulHetznerFirewall{
			id:        m.nextFWID,
			name:      req.Name,
			rules:     req.Rules,
			serverIDs: make(map[int64]bool),
		}
		for _, a := range req.ApplyTo {
			if a.Type == "server" && a.Server != nil {
				if m.countServerFirewallsLocked(a.Server.ID) >= hetznerMaxFirewallsPerSrv {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"error":{"code":"firewall_resource_limit_exceeded"}}`))
					return
				}
				fw.serverIDs[a.Server.ID] = true
			}
		}
		m.firewalls[fw.id] = fw
		act := m.newActionLocked(1, "success", "", "", nil)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"firewall": m.encodeFWLocked(fw),
			"actions":  []hetznerAction{act},
		})
		return
	}

	// /firewalls/{id}...
	if strings.HasPrefix(r.URL.Path, "/firewalls/") {
		rest := strings.TrimPrefix(r.URL.Path, "/firewalls/")
		parts := strings.Split(rest, "/")
		fwID, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			http.Error(w, "bad fw id", http.StatusBadRequest)
			return
		}
		fw, ok := m.firewalls[fwID]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && len(parts) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"firewall": m.encodeFWLocked(fw)})
			return
		}
		if r.Method == http.MethodDelete && len(parts) == 1 {
			if len(fw.serverIDs) > 0 {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"code":"resource_in_use","message":"firewall still attached"}}`))
				return
			}
			delete(m.firewalls, fwID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost && len(parts) == 3 && parts[1] == "actions" {
			switch parts[2] {
			case "remove_from_resources":
				var req struct {
					RemoveFrom []struct {
						Type   string `json:"type"`
						Server *struct {
							ID int64 `json:"id"`
						} `json:"server"`
					} `json:"remove_from"`
				}
				if err := json.Unmarshal(bodyBytes, &req); err != nil {
					http.Error(w, "bad remove_from", http.StatusBadRequest)
					return
				}
				for _, rm := range req.RemoveFrom {
					if rm.Type == "server" && rm.Server != nil {
						delete(fw.serverIDs, rm.Server.ID)
					}
				}
				act := m.newActionLocked(1, "success", "", "", nil)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{"actions": []hetznerAction{act}})
				return
			case "apply_to_resources":
				var req struct {
					ApplyTo []struct {
						Type   string `json:"type"`
						Server *struct {
							ID int64 `json:"id"`
						} `json:"server"`
					} `json:"apply_to"`
				}
				if err := json.Unmarshal(bodyBytes, &req); err != nil {
					http.Error(w, "bad apply_to", http.StatusBadRequest)
					return
				}
				for _, a := range req.ApplyTo {
					if a.Type == "server" && a.Server != nil {
						if !fw.serverIDs[a.Server.ID] && m.countServerFirewallsLocked(a.Server.ID) >= hetznerMaxFirewallsPerSrv {
							w.WriteHeader(http.StatusUnprocessableEntity)
							_, _ = w.Write([]byte(`{"error":{"code":"firewall_resource_limit_exceeded"}}`))
							return
						}
						fw.serverIDs[a.Server.ID] = true
					}
				}
				act := m.newActionLocked(0, "success", "", "", nil)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{"actions": []hetznerAction{act}})
				return
			case "set_rules":
				var req struct {
					Rules []map[string]any `json:"rules"`
				}
				if err := json.Unmarshal(bodyBytes, &req); err != nil {
					http.Error(w, "bad set_rules", http.StatusBadRequest)
					return
				}
				fw.rules = req.Rules
				act := m.newActionLocked(0, "success", "", "", nil)
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{"actions": []hetznerAction{act}})
				return
			}
		}
	}

	http.NotFound(w, r)
}

func (m *statefulHetznerMock) countServerFirewallsLocked(serverID int64) int {
	n := 0
	for _, fw := range m.firewalls {
		if fw.serverIDs[serverID] {
			n++
		}
	}
	return n
}

func (m *statefulHetznerMock) encodeFWLocked(fw *statefulHetznerFirewall) map[string]any {
	var applyTo []map[string]any
	for sid := range fw.serverIDs {
		applyTo = append(applyTo, map[string]any{
			"type":   "server",
			"server": map[string]any{"id": sid},
		})
	}
	if fw.hasLabel {
		applyTo = append(applyTo, map[string]any{
			"type":           "label_selector",
			"label_selector": map[string]any{"selector": "env=prod"},
		})
	}
	return map[string]any{
		"id":       fw.id,
		"name":     fw.name,
		"rules":    fw.rules,
		"apply_to": applyTo,
	}
}

func TestHetznerStatefulLockUnlockPollingAndSuspendUnsupported(t *testing.T) {
	const secret = "hetzner-super-secret-token"
	mock := newStatefulHetznerMock(12345, secret)
	srv := httptest.NewServer(http.HandlerFunc(mock.handler))
	defer srv.Close()

	// Supply untrimmed APIToken with whitespace/newline to verify trimming.
	ctrl := New(config.CloudConfig{
		Provider: "hetzner",
		APIToken: "  " + secret + "\n",
		Endpoint: srv.URL + "/",
	})
	hc := ctrl.(*hetznerController)
	hc.pollInitial = 5 * time.Millisecond
	hc.pollMax = 10 * time.Millisecond
	hc.retryBaseBackoff = 5 * time.Millisecond

	if ctrl.ProviderName() != "hetzner" {
		t.Fatalf("ProviderName = %q", ctrl.ProviderName())
	}
	if hc.client.Timeout != defaultHTTPTimeout {
		t.Fatalf("default hetzner timeout = %v, want %v", hc.client.Timeout, defaultHTTPTimeout)
	}

	ctx := context.Background()
	node := core.NodeInfo{ID: "srv-1", Name: "web-1", CloudInstanceID: "12345"}

	// 1. FirewallLock detaches BOTH server-applied firewalls (42, 99), detaches private net 500,
	//    records label-selected fw 101 without attempting invalid remove_from_resources, and
	//    creates deterministic vigil-lock-12345 with unroutable IPv4+IPv6 outbound rule.
	snapJSON, err := hc.FirewallLockWithSnapshot(ctx, node)
	if err != nil {
		t.Fatalf("FirewallLockWithSnapshot: %v", err)
	}
	var snap hetznerLockSnapshot
	if err := json.Unmarshal([]byte(snapJSON), &snap); err != nil {
		t.Fatalf("unmarshal lock snapshot: %v", err)
	}
	if len(snap.DetachedFirewallIDs) != 2 {
		t.Fatalf("DetachedFirewallIDs = %v, want 2 detached firewalls (42, 99)", snap.DetachedFirewallIDs)
	}
	if len(snap.DetachedNetworkIDs) != 1 || snap.DetachedNetworkIDs[0] != 500 {
		t.Fatalf("DetachedNetworkIDs = %v, want [500]", snap.DetachedNetworkIDs)
	}
	if len(snap.LabelSelectedFirewalls) != 1 || snap.LabelSelectedFirewalls[0] != 101 {
		t.Fatalf("LabelSelectedFirewalls = %v, want [101]", snap.LabelSelectedFirewalls)
	}
	if snap.LockFirewallName != "vigil-lock-12345" || snap.LockFirewallID == 0 {
		t.Fatalf("unexpected lock firewall metadata: %+v", snap)
	}

	mock.mu.Lock()
	if mock.firewalls[42].serverIDs[12345] || mock.firewalls[99].serverIDs[12345] {
		mock.mu.Unlock()
		t.Fatal("existing server-applied firewalls 42/99 were NOT detached from server 12345")
	}
	// Shared firewall 42 MUST still remain applied to unrelated server 99999!
	if !mock.firewalls[42].serverIDs[99999] {
		mock.mu.Unlock()
		t.Fatal("shared firewall 42 was accidentally removed from unrelated server 99999")
	}
	if mock.privateNets[500] {
		mock.mu.Unlock()
		t.Fatal("private network 500 was NOT detached")
	}
	lockFW := mock.firewalls[snap.LockFirewallID]
	if lockFW == nil || lockFW.name != "vigil-lock-12345" || !lockFW.serverIDs[12345] {
		mock.mu.Unlock()
		t.Fatalf("lockdown firewall not applied: %+v", lockFW)
	}
	if len(lockFW.rules) != 1 {
		mock.mu.Unlock()
		t.Fatalf("lockdown rules len = %d, want 1 outbound default-deny rule", len(lockFW.rules))
	}
	rule := lockFW.rules[0]
	if rule["direction"] != "out" || rule["protocol"] != "tcp" || rule["port"] != "1" {
		mock.mu.Unlock()
		t.Fatalf("unexpected lockdown rule: %+v", rule)
	}
	dests, _ := rule["destination_ips"].([]any)
	if len(dests) != 2 || dests[0] != "192.0.2.1/32" || dests[1] != "100::/64" {
		mock.mu.Unlock()
		t.Fatalf("lockdown destination_ips = %#v, want [192.0.2.1/32 100::/64]", dests)
	}
	mock.mu.Unlock()

	// 2. Repeated FirewallLock within the same second MUST reuse vigil-lock-12345 (no quota exhaustion / 409).
	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatalf("second FirewallLock failed: %v", err)
	}
	mock.mu.Lock()
	if mock.createCalls != 1 {
		mock.mu.Unlock()
		t.Fatalf("POST /firewalls called %d times, want 1 (must reuse vigil-lock-12345)", mock.createCalls)
	}
	mock.mu.Unlock()

	// 3. FirewallUnlock restores detached firewalls (42, 99), private network (500), and removes vigil-lock-12345.
	unlocker, ok := ctrl.(core.CloudUnlocker)
	if !ok {
		t.Fatal("hetznerController must implement core.CloudUnlocker")
	}
	if err := unlocker.FirewallUnlock(ctx, "12345", snapJSON); err != nil {
		t.Fatalf("FirewallUnlock: %v", err)
	}
	mock.mu.Lock()
	if !mock.firewalls[42].serverIDs[12345] || !mock.firewalls[99].serverIDs[12345] {
		mock.mu.Unlock()
		t.Fatal("FirewallUnlock failed to re-attach original firewalls 42 and 99")
	}
	if !mock.privateNets[500] {
		mock.mu.Unlock()
		t.Fatal("FirewallUnlock failed to re-attach private network 500")
	}
	if _, stillExists := mock.firewalls[snap.LockFirewallID]; stillExists {
		mock.mu.Unlock()
		t.Fatal("FirewallUnlock failed to delete vigil-lock-12345")
	}
	mock.mu.Unlock()

	// 4. Snapshot -> PowerOff MUST poll snapshot action to completion so server unlocks before PowerOff!
	snapID, err := ctrl.Snapshot(ctx, node)
	if err != nil || snapID != "987654" {
		t.Fatalf("Snapshot = (%q, %v), want (987654, nil)", snapID, err)
	}
	if err := ctrl.PowerOff(ctx, node); err != nil {
		t.Fatalf("PowerOff immediately after polled Snapshot failed: %v", err)
	}
	mock.mu.Lock()
	if mock.locked423s != 0 || !mock.poweredOff {
		mock.mu.Unlock()
		t.Fatalf("expected clean PowerOff with 0 locked-423s after Snapshot poll, got 423s=%d poweredOff=%v", mock.locked423s, mock.poweredOff)
	}
	mock.mu.Unlock()

	// 5. Suspend MUST return explicit ErrUnsupported (never silently call ACPI shutdown).
	if err := ctrl.Suspend(ctx, node); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Suspend err = %v, want ErrUnsupported", err)
	}
}

func TestHetzner423LockedRetryActionErrorAndFiveFirewallQuotaUnlock(t *testing.T) {
	const secret = "hetzner-retry-secret"

	// 1. Transient 423 locked + 429 RateLimit-Reset retry succeeds on attempt 3.
	var attempts atomic.Int32
	srvRetry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/actions/") {
			_, _ = w.Write([]byte(`{"action":{"id":55,"status":"success"}}`))
			return
		}
		n := attempts.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusLocked) // 423
			_, _ = w.Write([]byte(`{"error":{"code":"locked","message":"server locked"}}`))
		case 2:
			w.Header().Set("RateLimit-Reset", strconv.FormatInt(time.Now().Add(20*time.Millisecond).Unix(), 10))
			w.WriteHeader(http.StatusTooManyRequests) // 429
			_, _ = w.Write([]byte(`{"error":{"code":"rate_limit_exceeded"}}`))
		default:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"action":{"id":55,"status":"running"}}`))
		}
	}))
	defer srvRetry.Close()

	ctrl := New(config.CloudConfig{
		Provider:       "hetzner",
		APIToken:       secret,
		Endpoint:       srvRetry.URL,
		HTTPTimeoutSec: 12,
	}).(*hetznerController)
	ctrl.retryBaseBackoff = 5 * time.Millisecond
	ctrl.pollInitial = 5 * time.Millisecond
	if ctrl.client.Timeout != 12*time.Second {
		t.Fatalf("HTTPTimeoutSec not honored: got %v, want 12s", ctrl.client.Timeout)
	}
	if err := ctrl.PowerOff(context.Background(), core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err != nil {
		t.Fatalf("PowerOff should succeed after 423+429 retries, got: %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}

	// 2. Action polling returning status == "error" MUST fail (never false-positive success).
	srvActErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/actions/77" {
			_, _ = w.Write([]byte(`{"action":{"id":77,"status":"error","error":{"code":"action_failed","message":"disk full"}}}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"image":{"id":555},"action":{"id":77,"status":"running"}}`))
	}))
	defer srvActErr.Close()

	ctrlActErr := New(config.CloudConfig{
		Provider: "hetzner",
		APIToken: secret,
		Endpoint: srvActErr.URL,
	}).(*hetznerController)
	ctrlActErr.pollInitial = 5 * time.Millisecond
	if _, err := ctrlActErr.Snapshot(context.Background(), core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err == nil || !strings.Contains(err.Error(), "action_failed") {
		t.Fatalf("expected Snapshot to fail on action status=error, got: %v", err)
	}

	// 3. 5-firewall quota boundary during FirewallLock -> FirewallUnlock.
	mock5 := newStatefulHetznerMock(22222, secret)
	mock5.firewalls = map[int64]*statefulHetznerFirewall{
		1: {id: 1, name: "fw1", serverIDs: map[int64]bool{22222: true}},
		2: {id: 2, name: "fw2", serverIDs: map[int64]bool{22222: true}},
		3: {id: 3, name: "fw3", serverIDs: map[int64]bool{22222: true}},
		4: {id: 4, name: "fw4", serverIDs: map[int64]bool{22222: true}},
		5: {id: 5, name: "fw5", serverIDs: map[int64]bool{22222: true}},
	}
	mock5.privateNets = map[int64]bool{}
	srv5 := httptest.NewServer(http.HandlerFunc(mock5.handler))
	defer srv5.Close()
	ctrl5 := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv5.URL}).(*hetznerController)
	ctrl5.pollInitial = 5 * time.Millisecond
	snap5, err := ctrl5.FirewallLockWithSnapshot(context.Background(), core.NodeInfo{ID: "n5", CloudInstanceID: "22222"})
	if err != nil {
		t.Fatalf("Lock 5-fw server: %v", err)
	}
	if err := ctrl5.FirewallUnlock(context.Background(), "22222", snap5); err != nil {
		t.Fatalf("Unlock 5-fw server hit quota error: %v", err)
	}
	mock5.mu.Lock()
	if got := mock5.countServerFirewallsLocked(22222); got != 5 {
		mock5.mu.Unlock()
		t.Fatalf("restored firewall count = %d, want 5", got)
	}
	mock5.mu.Unlock()

	// 4. Invalid IDs rejected BEFORE any HTTP call.
	var badCalls atomic.Int32
	srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvBad.Close()
	ctrlBad := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srvBad.URL})
	for _, badInst := range []string{"123/../999", "abc", "123?foo=bar", "123 456", "-1"} {
		badNode := core.NodeInfo{ID: "n-bad", CloudInstanceID: badInst}
		if err := ctrlBad.PowerOff(context.Background(), badNode); err == nil {
			t.Fatalf("expected PowerOff(%q) rejected", badInst)
		}
		if _, err := ctrlBad.Snapshot(context.Background(), badNode); err == nil {
			t.Fatalf("expected Snapshot(%q) rejected", badInst)
		}
		if err := ctrlBad.FirewallLock(context.Background(), badNode); err == nil {
			t.Fatalf("expected FirewallLock(%q) rejected", badInst)
		}
	}
	ctrlBadFW := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srvBad.URL, FirewallID: "42/../99"})
	if err := ctrlBadFW.FirewallLock(context.Background(), core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err == nil {
		t.Fatal("expected invalid FirewallID rejected")
	}
	if badCalls.Load() != 0 {
		t.Fatalf("invalid IDs triggered %d HTTP calls, want 0", badCalls.Load())
	}

	// 5. Redaction of APIToken in error bodies.
	ctrlErr := New(config.CloudConfig{Provider: "hetzner", APIToken: "wrong-token", Endpoint: srv5.URL}).(*hetznerController)
	_, err = ctrlErr.doJSON(context.Background(), http.MethodGet, "/servers/22222", nil)
	if err == nil || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("expected 401 error without leaking token, got: %v", err)
	}
}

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
			// Simulate Proxmox live-migration error in HTTP status text + empty JSON data.
			http.Error(w, `{"data":null}`, http.StatusInternalServerError)
			// Note: httptest sets status text to "500 Internal Server Error", so put config msg in body too.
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
	ctrlNoTLS := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: token,
		Endpoint: tlsSrv.URL,
	})
	if err := ctrlNoTLS.PowerOff(ctx, qemuNode); err == nil {
		t.Fatal("expected self-signed Proxmox TLS without TLSCAFile/TLSCertFP to fail x509")
	}

	// 2. Wrong TLSCertFP MUST fail closed!
	ctrlBadPin := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  token,
		Endpoint:  tlsSrv.URL,
		TLSCertFP: strings.Repeat("00", 32),
	})
	if err := ctrlBadPin.PowerOff(ctx, qemuNode); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fingerprint mismatch error, got: %v", err)
	}

	// 3. Valid TLSCertFP pin + PVEAPIToken= prefix + trailing /api2/json MUST succeed!
	ctrlPin := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  "  PVEAPIToken=" + token + "\n",
		Endpoint:  tlsSrv.URL + "/api2/json/",
		TLSCertFP: certFP,
	}).(*proxmoxController)
	ctrlPin.pollInitial = 5 * time.Millisecond
	ctrlPin.retryBaseBackoff = 5 * time.Millisecond
	if err := ctrlPin.Suspend(ctx, qemuNode); err != nil {
		t.Fatalf("Proxmox Suspend(qemu) with cert pin failed: %v", err)
	}

	// 4. Valid TLSCAFile: QEMU FirewallLock sets link_down=1 on all net<N>, Unlock restores link_down=0.
	ctrlCA := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  token,
		Endpoint:  tlsSrv.URL,
		TLSCAFile: caFile,
	}).(*proxmoxController)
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
	if err := ctrlCA.Suspend(ctx, lxcNode); !errors.Is(err, ErrUnsupported) {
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

	ctrl := New(config.CloudConfig{Provider: "proxmox", APIToken: token, Endpoint: srv.URL}).(*proxmoxController)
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
	_, err := ctrl.doJSON(context.Background(), http.MethodPost, "/empty500", nil)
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

	ctrl := New(config.CloudConfig{
		Provider: "proxmox",
		APIToken: "root@pam!vigil=secret",
		Endpoint: srv.URL,
	})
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

func TestWebhookStrictSnapshotHeaderOrderRedactionAndRetry(t *testing.T) {
	const (
		secret    = "webhook-hmac-top-secret"
		headerKey = "super-secret-api-header-value"
	)

	var mu sync.Mutex
	var actions []string
	var gotSig, gotTS, gotCT, gotCustom string
	var gotBody []byte
	var snapResp string
	var retryHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var p webhookPayload
		if err := json.Unmarshal(b, &p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		actions = append(actions, p.Action)
		gotSig = r.Header.Get("X-Vigil-Signature-256")
		gotTS = r.Header.Get("X-Vigil-Timestamp")
		gotCT = r.Header.Get("Content-Type")
		gotCustom = r.Header.Get("X-API-Key")
		curSnap := snapResp
		gotBody = b
		mu.Unlock()

		switch r.URL.Path {
		case "/err":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("leaked secret=" + secret + " hdr=" + headerKey))
		case "/retry":
			if retryHits.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("slow down"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(http.StatusOK)
			if p.Action == "snapshot" {
				_, _ = w.Write([]byte(curSnap))
			} else {
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		}
	}))
	defer srv.Close()

	// WebhookHeaders attempts to spoof reserved headers — reserved headers MUST win!
	ctrl := New(config.CloudConfig{
		Provider:      "webhook",
		WebhookURL:    srv.URL + "/hook",
		WebhookSecret: secret,
		WebhookHeaders: map[string]string{
			"X-API-Key":             headerKey,
			"X-Vigil-Timestamp":     "1",
			"X-Vigil-Signature-256": "sha256=forged",
			"Content-Type":          "text/plain",
		},
	}).(*webhookController)
	if ctrl.client.Timeout != defaultWebhookHTTPTimeout {
		t.Fatalf("webhook default timeout = %v, want %v", ctrl.client.Timeout, defaultWebhookHTTPTimeout)
	}

	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "edge-1"}
	if err := ctrl.FirewallLock(ctx, node); err != nil {
		t.Fatalf("FirewallLock: %v", err)
	}

	mu.Lock()
	if gotCustom != headerKey {
		mu.Unlock()
		t.Fatalf("X-API-Key = %q, want %q", gotCustom, headerKey)
	}
	if gotCT != "application/json" {
		mu.Unlock()
		t.Fatalf("Content-Type overwritten by WebhookHeaders: %q", gotCT)
	}
	if gotTS == "1" {
		mu.Unlock()
		t.Fatal("X-Vigil-Timestamp was overwritten by WebhookHeaders!")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(gotTS))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		mu.Unlock()
		t.Fatalf("X-Vigil-Signature-256 = %q, want %q", gotSig, wantSig)
	}
	mu.Unlock()

	// Snapshot strict validation: reject invalid JSON, {"ok":false}, and missing snapshot_id/id.
	for _, badBody := range []string{
		"not-json",
		`{"ok":false,"snapshot_id":"snap-1"}`,
		`{"ok":true}`,
		`{"snapshot_id":"   "}`,
	} {
		mu.Lock()
		snapResp = badBody
		mu.Unlock()
		if id, err := ctrl.Snapshot(ctx, node); err == nil {
			t.Fatalf("Snapshot(%s) succeeded with fabricated id=%q, want error", badBody, id)
		}
	}

	// Valid snapshot_id and id responses succeed.
	mu.Lock()
	snapResp = `{"ok":true,"snapshot_id":"wh-snap-42"}`
	mu.Unlock()
	if id, err := ctrl.Snapshot(ctx, node); err != nil || id != "wh-snap-42" {
		t.Fatalf("Snapshot(snapshot_id) = (%q, %v), want (wh-snap-42, nil)", id, err)
	}
	mu.Lock()
	snapResp = `{"id":"wh-id-99"}`
	mu.Unlock()
	if id, err := ctrl.Snapshot(ctx, node); err != nil || id != "wh-id-99" {
		t.Fatalf("Snapshot(id) = (%q, %v), want (wh-id-99, nil)", id, err)
	}

	// Error body MUST redact BOTH WebhookSecret AND WebhookHeaders values!
	ctrlErr := New(config.CloudConfig{
		Provider:       "webhook",
		WebhookURL:     srv.URL + "/err",
		WebhookSecret:  secret,
		WebhookHeaders: map[string]string{"X-API-Key": headerKey},
	})
	err := ctrlErr.PowerOff(ctx, node)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), headerKey) {
		t.Fatalf("expected WebhookSecret and WebhookHeaders redacted from error, got: %v", err)
	}

	// URL error must strip secret path/query tokens via netguard.SanitizeURLError.
	ctrlURLSecret := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: "http://127.0.0.1:1/secret-hook-path?token=leaked-query-token",
	})
	err = ctrlURLSecret.PowerOff(ctx, node)
	if err == nil || strings.Contains(err.Error(), "secret-hook-path") || strings.Contains(err.Error(), "leaked-query-token") {
		t.Fatalf("URL path/query token leaked in *url.Error: %v", err)
	}

	// 429 retry succeeds on second attempt.
	ctrlRetry := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: srv.URL + "/retry",
	}).(*webhookController)
	ctrlRetry.retryBaseBackoff = 5 * time.Millisecond
	// Override Retry-After wait to keep test fast: use 503 path or let 1s pass cleanly.
	ctxFast, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := ctrlRetry.PowerOff(ctxFast, node); err != nil {
		t.Fatalf("webhook 429 retry failed: %v", err)
	}
	if retryHits.Load() != 2 {
		t.Fatalf("retryHits = %d, want 2", retryHits.Load())
	}
}

func TestCloudControllerBlocksMetadataSSRF(t *testing.T) {
	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "12345"}

	blockedURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://[fe80::1]/",
		"http://0.0.0.0/",
		"http://[64:ff9b:1::1]/",
		"http://[2002::1]/",
	}

	for _, u := range blockedURLs {
		wh := New(config.CloudConfig{Provider: "webhook", WebhookURL: u})
		if err := wh.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("webhook(%s): expected netguard.ErrBlockedIP, got: %v", u, err)
		}

		hz := NewWithClient(config.CloudConfig{Provider: "hetzner", APIToken: "tok", Endpoint: u}, &http.Client{})
		if err := hz.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("hetzner(%s): expected netguard.ErrBlockedIP, got: %v", u, err)
		}

		px := New(config.CloudConfig{Provider: "proxmox", APIToken: "root@pam!t=secret", Endpoint: u, InstanceID: "pve1/100"})
		if err := px.PowerOff(ctx, core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "pve1/100"}); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("proxmox(%s): expected netguard.ErrBlockedIP, got: %v", u, err)
		}
	}
}
