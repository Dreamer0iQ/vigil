package hetzner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
				if m.countServerFirewallsLocked(a.Server.ID) >= maxFirewallsPerServer {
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
						if !fw.serverIDs[a.Server.ID] && m.countServerFirewallsLocked(a.Server.ID) >= maxFirewallsPerServer {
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
	hc, err := New(config.CloudConfig{
		Provider: "hetzner",
		APIToken: "  " + secret + "\n",
		Endpoint: srv.URL + "/",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hc.pollInitial = 5 * time.Millisecond
	hc.pollMax = 10 * time.Millisecond
	hc.retryBaseBackoff = 5 * time.Millisecond

	if hc.ProviderName() != "hetzner" {
		t.Fatalf("ProviderName = %q", hc.ProviderName())
	}
	if hc.client.Timeout != common.DefaultHTTPTimeout {
		t.Fatalf("default hetzner timeout = %v, want %v", hc.client.Timeout, common.DefaultHTTPTimeout)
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
	var snap lockSnapshot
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
	if err := hc.FirewallLock(ctx, node); err != nil {
		t.Fatalf("second FirewallLock failed: %v", err)
	}
	mock.mu.Lock()
	if mock.createCalls != 1 {
		mock.mu.Unlock()
		t.Fatalf("POST /firewalls called %d times, want 1 (must reuse vigil-lock-12345)", mock.createCalls)
	}
	mock.mu.Unlock()

	// 3. FirewallUnlock restores detached firewalls (42, 99), private network (500), and removes vigil-lock-12345.
	var ctrl core.CloudController = hc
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
	snapID, err := hc.Snapshot(ctx, node)
	if err != nil || snapID != "987654" {
		t.Fatalf("Snapshot = (%q, %v), want (987654, nil)", snapID, err)
	}
	if err := hc.PowerOff(ctx, node); err != nil {
		t.Fatalf("PowerOff immediately after polled Snapshot failed: %v", err)
	}
	mock.mu.Lock()
	if mock.locked423s != 0 || !mock.poweredOff {
		mock.mu.Unlock()
		t.Fatalf("expected clean PowerOff with 0 locked-423s after Snapshot poll, got 423s=%d poweredOff=%v", mock.locked423s, mock.poweredOff)
	}
	mock.mu.Unlock()

	// 5. Suspend MUST return explicit ErrUnsupported (never silently call ACPI shutdown).
	if err := hc.Suspend(ctx, node); !errors.Is(err, common.ErrUnsupported) {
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

	ctrl, err := New(config.CloudConfig{
		Provider:       "hetzner",
		APIToken:       secret,
		Endpoint:       srvRetry.URL,
		HTTPTimeoutSec: 12,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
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

	ctrlActErr, err := New(config.CloudConfig{
		Provider: "hetzner",
		APIToken: secret,
		Endpoint: srvActErr.URL,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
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
	ctrl5, err := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv5.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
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
	ctrlBad, err := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srvBad.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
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
	ctrlBadFW, err := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srvBad.URL, FirewallID: "42/../99"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := ctrlBadFW.FirewallLock(context.Background(), core.NodeInfo{ID: "n1", CloudInstanceID: "12345"}); err == nil {
		t.Fatal("expected invalid FirewallID rejected")
	}
	if badCalls.Load() != 0 {
		t.Fatalf("invalid IDs triggered %d HTTP calls, want 0", badCalls.Load())
	}

	// 5. Redaction of APIToken in error bodies.
	ctrlErr, err := New(config.CloudConfig{Provider: "hetzner", APIToken: "wrong-token", Endpoint: srv5.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = ctrlErr.doJSON(context.Background(), http.MethodGet, "/servers/22222", nil)
	if err == nil || strings.Contains(err.Error(), "wrong-token") {
		t.Fatalf("expected 401 error without leaking token, got: %v", err)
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

		hc, err := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv.URL})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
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

		hc, err := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv.URL})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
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
		var snap lockSnapshot
		if err := json.Unmarshal([]byte(partialSnapJSON), &snap); err != nil {
			t.Fatalf("unmarshal partial snapshot: %v", err)
		}
		if snap.LockFirewallID == 0 || len(snap.DetachedFirewallIDs) != 1 {
			t.Fatalf("partial snapshot missing mutated state: %+v", snap)
		}

		// Recovery via FirewallUnlock using cached snapshot (empty snapshotJSON arg) restores everything!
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
				if totalAttached >= maxFirewallsPerServer {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = w.Write([]byte(`{"error":{"code":"firewall_resource_limit_exceeded"}}`))
					return
				}
			}
			mock.handler(w, r)
		}))
		defer srv.Close()

		hc, err := New(config.CloudConfig{Provider: "hetzner", APIToken: secret, Endpoint: srv.URL})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		hc.pollInitial = 2 * time.Millisecond
		hc.retryBaseBackoff = 2 * time.Millisecond

		snapJSON, err := hc.FirewallLockWithSnapshot(ctx, core.NodeInfo{ID: "n-lbl", CloudInstanceID: "33333"})
		if err != nil {
			t.Fatalf("FirewallLockWithSnapshot (4 server + 1 label): %v", err)
		}
		var snap lockSnapshot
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
