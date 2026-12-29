// Package hetzner implements the Hetzner Cloud out-of-band kill-switch controller.
package hetzner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/config"
	"vigil/internal/core"
)

const (
	defaultEndpoint       = "https://api.hetzner.cloud/v1"
	maxFirewallsPerServer = 5
)

// Hetzner Cloud Firewalls permit ALL outbound IPv4+IPv6 traffic by default when zero
// outbound rules are configured. Including a single unroutable dummy outbound rule
// (RFC 5737 TEST-NET-1 192.0.2.1/32 + RFC 6666 discard 100::/64) forces Hetzner to
// enforce outbound default-deny for both IPv4 and IPv6 while keeping inbound default-deny.
var lockdownRules = []map[string]any{
	{
		"direction":       "out",
		"protocol":        "tcp",
		"port":            "1",
		"destination_ips": []string{"192.0.2.1/32", "100::/64"},
		"description":     "vigil lockdown: enforce outbound default-deny IPv4+IPv6",
	},
}

var (
	_ core.CloudController = (*Controller)(nil)
	_ core.CloudUnlocker   = (*Controller)(nil)
)

// Controller drives out-of-band firewall lock/unlock, snapshot, and power-off via Hetzner Cloud API.
type Controller struct {
	cfg              config.CloudConfig
	apiToken         string
	endpoint         string
	client           *http.Client
	maxRetries       int
	retryBaseBackoff time.Duration
	pollInitial      time.Duration
	pollMax          time.Duration

	snapMu        sync.Mutex
	lastSnapshots map[string]string
}

type hetznerAction struct {
	ID       int64  `json:"id"`
	Status   string `json:"status"`
	Progress int    `json:"progress"`
	Error    *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type hetznerActionEnvelope struct {
	Action  *hetznerAction  `json:"action"`
	Actions []hetznerAction `json:"actions"`
}

type lockSnapshot struct {
	Provider               string  `json:"provider"`
	ServerID               int64   `json:"server_id"`
	LockFirewallID         int64   `json:"lock_firewall_id,omitempty"`
	LockFirewallName       string  `json:"lock_firewall_name,omitempty"`
	DetachedFirewallIDs    []int64 `json:"detached_firewall_ids,omitempty"`
	DetachedNetworkIDs     []int64 `json:"detached_network_ids,omitempty"`
	LabelSelectedFirewalls []int64 `json:"label_selected_firewalls,omitempty"`
}

type firewallDetail struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	ApplyTo []struct {
		Type   string `json:"type"`
		Server *struct {
			ID int64 `json:"id"`
		} `json:"server"`
	} `json:"apply_to"`
}

// New constructs a Hetzner Cloud controller with a hardened default HTTP client.
func New(cfg config.CloudConfig) (*Controller, error) {
	return NewWithClient(cfg, nil)
}

// NewWithClient constructs a Hetzner Cloud controller using client wrapped with
// hardened transport, TLS pinning/CA, redirect blocking, and netguard SSRF protection.
func NewWithClient(cfg config.CloudConfig, client *http.Client) (*Controller, error) {
	safeClient, err := common.EnsureSafeHTTPClientWithConfig(client, cfg, common.DefaultHTTPTimeout)
	if err != nil {
		return nil, err
	}
	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if ep == "" {
		ep = defaultEndpoint
	}
	return &Controller{
		cfg:              cfg,
		apiToken:         strings.TrimSpace(cfg.APIToken),
		endpoint:         ep,
		client:           safeClient,
		maxRetries:       common.DefaultMaxRetries,
		retryBaseBackoff: common.DefaultRetryBaseBackoff,
		pollInitial:      common.DefaultPollInitial,
		pollMax:          common.DefaultPollMax,
		lastSnapshots:    make(map[string]string),
	}, nil
}

func (h *Controller) ProviderName() string { return "hetzner" }

// LastLockSnapshot returns the most recent pre-lock snapshot JSON captured for instanceID.
func (h *Controller) LastLockSnapshot(instanceID string) string {
	h.snapMu.Lock()
	defer h.snapMu.Unlock()
	return h.lastSnapshots[strings.TrimSpace(instanceID)]
}

func (h *Controller) saveSnapshot(id, snapJSON string) {
	h.snapMu.Lock()
	if h.lastSnapshots == nil {
		h.lastSnapshots = make(map[string]string)
	}
	h.lastSnapshots[id] = snapJSON
	h.snapMu.Unlock()
}

func (h *Controller) instanceID(node core.NodeInfo) (string, error) {
	id := strings.TrimSpace(node.CloudInstanceID)
	if id == "" {
		id = strings.TrimSpace(h.cfg.InstanceID)
	}
	if id == "" {
		return "", fmt.Errorf("hetzner: missing instance ID for node %q", node.Name)
	}
	if !common.ReNumericID.MatchString(id) {
		return "", fmt.Errorf("hetzner: invalid numeric server ID %q", id)
	}
	return id, nil
}

func (h *Controller) doJSONWithStatus(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if h.apiToken == "" {
		return 0, nil, fmt.Errorf("hetzner: %w (missing api_token)", common.ErrNotConfigured)
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("hetzner: marshal request: %w", err)
		}
	}
	resp, respBody, err := common.DoHTTPWithRetry(ctx, h.client, func() (*http.Request, error) {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, h.endpoint+path, reader)
		if reqErr != nil {
			return nil, fmt.Errorf("hetzner: build request: %w", reqErr)
		}
		req.Header.Set("Authorization", "Bearer "+h.apiToken)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}, false, h.maxRetries, h.retryBaseBackoff)
	if err != nil {
		return 0, nil, fmt.Errorf("hetzner %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, respBody, fmt.Errorf("hetzner %s %s: HTTP %d: %s",
			method, path, resp.StatusCode, common.SanitizeBody(respBody, h.apiToken))
	}
	return resp.StatusCode, respBody, nil
}

func (h *Controller) doJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	_, respBody, err := h.doJSONWithStatus(ctx, method, path, body)
	return respBody, err
}

func formatActionError(a hetznerAction) error {
	if a.Error != nil && (a.Error.Code != "" || a.Error.Message != "") {
		return fmt.Errorf("hetzner action %d failed (%s): %s", a.ID, a.Error.Code, a.Error.Message)
	}
	return fmt.Errorf("hetzner action %d failed (status=%q)", a.ID, a.Status)
}

func (h *Controller) waitAction(ctx context.Context, a hetznerAction) error {
	switch strings.ToLower(strings.TrimSpace(a.Status)) {
	case "success":
		return nil
	case "error":
		return formatActionError(a)
	}
	if a.ID <= 0 {
		return nil
	}
	path := fmt.Sprintf("/actions/%d", a.ID)
	err := common.PollWithBackoff(ctx, h.pollInitial, h.pollMax, func() (bool, error) {
		body, err := h.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return false, fmt.Errorf("hetzner poll action %d: %w", a.ID, err)
		}
		var env struct {
			Action hetznerAction `json:"action"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return false, fmt.Errorf("hetzner decode action %d: %w", a.ID, err)
		}
		switch strings.ToLower(strings.TrimSpace(env.Action.Status)) {
		case "success":
			return true, nil
		case "error":
			return false, formatActionError(env.Action)
		case "", "running":
			return false, nil
		default:
			return false, fmt.Errorf("hetzner action %d unexpected status %q", a.ID, env.Action.Status)
		}
	})
	if err != nil {
		if ctx.Err() != nil && err == ctx.Err() {
			return fmt.Errorf("hetzner wait action %d: %w", a.ID, err)
		}
		return err
	}
	return nil
}

func (h *Controller) waitResponseActions(ctx context.Context, body []byte) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	var env hetznerActionEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil
	}
	if env.Action != nil {
		if err := h.waitAction(ctx, *env.Action); err != nil {
			return err
		}
	}
	for _, a := range env.Actions {
		if err := h.waitAction(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

func (h *Controller) getFirewall(ctx context.Context, fwID int64) (*firewallDetail, error) {
	body, err := h.doJSON(ctx, http.MethodGet, fmt.Sprintf("/firewalls/%d", fwID), nil)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Firewall firewallDetail `json:"firewall"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("hetzner decode firewall %d: %w", fwID, err)
	}
	return &parsed.Firewall, nil
}

func (h *Controller) findFirewallByName(ctx context.Context, name string) (*firewallDetail, error) {
	body, err := h.doJSON(ctx, http.MethodGet, "/firewalls?name="+url.QueryEscape(name), nil)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Firewalls []firewallDetail `json:"firewalls"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("hetzner decode firewall list: %w", err)
	}
	for i := range parsed.Firewalls {
		if parsed.Firewalls[i].Name == name {
			return &parsed.Firewalls[i], nil
		}
	}
	return nil, nil
}

func (h *Controller) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	_, err := h.FirewallLockWithSnapshot(ctx, node)
	return err
}

// FirewallLockWithSnapshot isolates a Hetzner Cloud server by creating/verifying
// a deterministic vigil-lock-<serverID> firewall enforcing inbound AND outbound
// default-deny (IPv4+IPv6), applying it FIRST whenever a firewall slot is available
// (or after freeing a single slot when 5 firewalls are attached so the server is
// never left firewall-less), then detaching all pre-existing server-applied
// firewalls and private networks. On any failure after a mutation has occurred,
// the partial snapshot is persisted into lastSnapshots and returned alongside the
// error so FirewallUnlock can always recover.
func (h *Controller) FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	id, err := h.instanceID(node)
	if err != nil {
		return "", err
	}
	if fwID := strings.TrimSpace(h.cfg.FirewallID); fwID != "" && !common.ReNumericID.MatchString(fwID) {
		return "", fmt.Errorf("hetzner: invalid numeric firewall ID %q", fwID)
	}
	serverID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return "", fmt.Errorf("hetzner: invalid numeric server ID %q: %w", id, err)
	}

	// 1. Fetch server state to discover all attached firewalls and private networks.
	srvBody, err := h.doJSON(ctx, http.MethodGet, "/servers/"+id, nil)
	if err != nil {
		return "", err
	}
	var srvResp struct {
		Server struct {
			ID        int64 `json:"id"`
			PublicNet struct {
				Firewalls []struct {
					ID     int64  `json:"id"`
					Status string `json:"status"`
				} `json:"firewalls"`
			} `json:"public_net"`
			PrivateNet []struct {
				Network int64  `json:"network"`
				IP      string `json:"ip"`
			} `json:"private_net"`
		} `json:"server"`
	}
	if err := json.Unmarshal(srvBody, &srvResp); err != nil {
		return "", fmt.Errorf("hetzner: decode server %s: %w", id, err)
	}

	lockName := fmt.Sprintf("vigil-lock-%s", id)
	snap := lockSnapshot{
		Provider:         "hetzner",
		ServerID:         serverID,
		LockFirewallName: lockName,
	}

	var (
		lockFWID              int64
		lockAlreadyApplied    bool
		existingAttachedCount int
		detachableFWIDs       []int64
	)

	// 2. Inspect ALL currently attached firewalls (read-only) before performing any mutation.
	for _, fw := range srvResp.Server.PublicNet.Firewalls {
		if fw.ID <= 0 {
			continue
		}
		existingAttachedCount++
		detail, detErr := h.getFirewall(ctx, fw.ID)
		if detErr != nil {
			return "", fmt.Errorf("hetzner: inspect attached firewall %d: %w", fw.ID, detErr)
		}
		if detail.Name == lockName {
			lockFWID = fw.ID
			lockAlreadyApplied = true
			continue
		}
		hasServerRef := false
		hasLabelSelector := false
		for _, target := range detail.ApplyTo {
			switch target.Type {
			case "server":
				if target.Server != nil && target.Server.ID == serverID {
					hasServerRef = true
				}
			case "label_selector":
				hasLabelSelector = true
			}
		}
		if hasLabelSelector {
			slog.Warn("hetzner: label-selected firewall remains attached to server during FirewallLock; remove matching server labels in Hetzner Cloud for full isolation",
				"server_id", serverID,
				"firewall_id", fw.ID,
				"firewall_name", detail.Name,
			)
			snap.LabelSelectedFirewalls = append(snap.LabelSelectedFirewalls, fw.ID)
		}
		if hasServerRef || (!hasLabelSelector && len(detail.ApplyTo) == 0) {
			detachableFWIDs = append(detachableFWIDs, fw.ID)
		}
	}

	mutated := false
	persistPartial := func(opErr error) (string, error) {
		if !mutated {
			return "", opErr
		}
		b, _ := json.Marshal(snap)
		snapJSON := string(b)
		h.saveSnapshot(id, snapJSON)
		return snapJSON, opErr
	}

	applyLockToServer := func(fwID int64) error {
		if lockAlreadyApplied {
			return nil
		}
		appBody, appErr := h.doJSON(ctx, http.MethodPost, fmt.Sprintf("/firewalls/%d/actions/apply_to_resources", fwID), map[string]any{
			"apply_to": []map[string]any{
				{
					"type":   "server",
					"server": map[string]any{"id": serverID},
				},
			},
		})
		if appErr != nil {
			return appErr
		}
		mutated = true
		lockAlreadyApplied = true
		return h.waitResponseActions(ctx, appBody)
	}

	applyExisting := func(fwID int64, applyNow bool) error {
		setBody, setErr := h.doJSON(ctx, http.MethodPost, fmt.Sprintf("/firewalls/%d/actions/set_rules", fwID), map[string]any{
			"rules": lockdownRules,
		})
		if setErr != nil {
			return setErr
		}
		lockFWID = fwID
		snap.LockFirewallID = fwID
		mutated = true
		if err := h.waitResponseActions(ctx, setBody); err != nil {
			return err
		}
		if applyNow {
			return applyLockToServer(fwID)
		}
		return nil
	}

	ensureLockFirewall := func(applyNow bool) error {
		if lockFWID == 0 {
			if existing, findErr := h.findFirewallByName(ctx, lockName); findErr == nil && existing != nil && existing.ID > 0 {
				lockFWID = existing.ID
			}
		}
		if lockFWID != 0 {
			return applyExisting(lockFWID, applyNow)
		}
		payload := map[string]any{
			"name":  lockName,
			"rules": lockdownRules,
		}
		if applyNow {
			payload["apply_to"] = []map[string]any{
				{
					"type":   "server",
					"server": map[string]any{"id": serverID},
				},
			}
		}
		statusCode, createBody, createErr := h.doJSONWithStatus(ctx, http.MethodPost, "/firewalls", payload)
		if createErr != nil {
			// Handle concurrent creation race (409 uniqueness_error) by reusing the existing firewall.
			if statusCode == http.StatusConflict && bytes.Contains(bytes.ToLower(createBody), []byte("uniqueness_error")) {
				existing, findErr := h.findFirewallByName(ctx, lockName)
				if findErr != nil || existing == nil || existing.ID <= 0 {
					return createErr
				}
				return applyExisting(existing.ID, applyNow)
			}
			return createErr
		}
		var created struct {
			Firewall struct {
				ID int64 `json:"id"`
			} `json:"firewall"`
		}
		_ = json.Unmarshal(createBody, &created)
		lockFWID = created.Firewall.ID
		snap.LockFirewallID = lockFWID
		mutated = true
		if applyNow {
			lockAlreadyApplied = true
		}
		return h.waitResponseActions(ctx, createBody)
	}

	detachFW := func(fwID int64) error {
		rmBody, rmErr := h.doJSON(ctx, http.MethodPost,
			fmt.Sprintf("/firewalls/%d/actions/remove_from_resources", fwID),
			map[string]any{
				"remove_from": []map[string]any{
					{
						"type":   "server",
						"server": map[string]any{"id": serverID},
					},
				},
			},
		)
		if rmErr != nil {
			return fmt.Errorf("hetzner: detach firewall %d from server %s: %w", fwID, id, rmErr)
		}
		mutated = true
		snap.DetachedFirewallIDs = append(snap.DetachedFirewallIDs, fwID)
		if err := h.waitResponseActions(ctx, rmBody); err != nil {
			return fmt.Errorf("hetzner: wait detach firewall %d: %w", fwID, err)
		}
		return nil
	}

	// 3. Create/verify vigil-lock-<serverID> FIRST, applying it immediately whenever
	//    fewer than 5 firewalls are currently attached so the server is never left
	//    firewall-less during detachment of old firewalls.
	canApplyFirst := lockAlreadyApplied || existingAttachedCount < maxFirewallsPerServer
	if err := ensureLockFirewall(canApplyFirst); err != nil {
		return persistPartial(err)
	}

	// 4. Detach EVERY pre-existing server-applied firewall (additive Hetzner rules would
	//    otherwise keep previously permitted ports open). When 5 firewalls were already
	//    attached, detach just the first firewall to free 1 slot, immediately apply
	//    vigil-lock-<serverID>, and then detach the rest so the server is never firewall-less.
	for _, fwID := range detachableFWIDs {
		if err := detachFW(fwID); err != nil {
			return persistPartial(err)
		}
		if !lockAlreadyApplied {
			if err := applyLockToServer(lockFWID); err != nil {
				return persistPartial(err)
			}
		}
	}
	if !lockAlreadyApplied {
		if err := applyLockToServer(lockFWID); err != nil {
			return persistPartial(err)
		}
	}

	// 5. Detach all private networks (Hetzner firewalls never filter Private Network traffic).
	for _, pn := range srvResp.Server.PrivateNet {
		if pn.Network <= 0 {
			continue
		}
		dnBody, dnErr := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/detach_from_network", map[string]any{
			"network": pn.Network,
		})
		if dnErr != nil {
			return persistPartial(fmt.Errorf("hetzner: detach private network %d from server %s: %w", pn.Network, id, dnErr))
		}
		mutated = true
		snap.DetachedNetworkIDs = append(snap.DetachedNetworkIDs, pn.Network)
		if err := h.waitResponseActions(ctx, dnBody); err != nil {
			return persistPartial(fmt.Errorf("hetzner: wait detach private network %d: %w", pn.Network, err))
		}
	}

	b, _ := json.Marshal(snap)
	snapJSON := string(b)
	h.saveSnapshot(id, snapJSON)
	return snapJSON, nil
}

// FirewallUnlock reverses FirewallLock by restoring previously detached firewalls and
// private networks and removing the Vigil-managed vigil-lock-<serverID> firewall.
func (h *Controller) FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		id = strings.TrimSpace(h.cfg.InstanceID)
	}
	if !common.ReNumericID.MatchString(id) {
		return fmt.Errorf("hetzner: invalid numeric server ID %q", id)
	}
	serverID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return fmt.Errorf("hetzner: invalid numeric server ID %q: %w", id, err)
	}

	rawSnap := strings.TrimSpace(snapshotJSON)
	if rawSnap == "" {
		rawSnap = h.LastLockSnapshot(id)
	}
	var snap lockSnapshot
	if rawSnap != "" {
		if err := json.Unmarshal([]byte(rawSnap), &snap); err != nil {
			return fmt.Errorf("hetzner: invalid unlock snapshot JSON: %w", err)
		}
	}

	lockName := fmt.Sprintf("vigil-lock-%s", id)
	lockFWID := snap.LockFirewallID
	if lockFWID <= 0 {
		if existing, findErr := h.findFirewallByName(ctx, lockName); findErr == nil && existing != nil {
			lockFWID = existing.ID
		}
	}

	reattachFW := func(fwID int64) error {
		body, err := h.doJSON(ctx, http.MethodPost, fmt.Sprintf("/firewalls/%d/actions/apply_to_resources", fwID), map[string]any{
			"apply_to": []map[string]any{
				{
					"type":   "server",
					"server": map[string]any{"id": serverID},
				},
			},
		})
		if err != nil {
			return fmt.Errorf("hetzner: re-attach firewall %d: %w", fwID, err)
		}
		return h.waitResponseActions(ctx, body)
	}

	detachAndDeleteLock := func() error {
		if lockFWID <= 0 {
			return nil
		}
		rmStatus, rmBody, rmErr := h.doJSONWithStatus(ctx, http.MethodPost,
			fmt.Sprintf("/firewalls/%d/actions/remove_from_resources", lockFWID),
			map[string]any{
				"remove_from": []map[string]any{
					{
						"type":   "server",
						"server": map[string]any{"id": serverID},
					},
				},
			},
		)
		if rmErr != nil && rmStatus != http.StatusNotFound {
			lowerBody := strings.ToLower(string(rmBody))
			alreadyDetached := rmStatus == http.StatusUnprocessableEntity &&
				(strings.Contains(lowerBody, "firewall_resource_not_found") || strings.Contains(lowerBody, "not applied"))
			if !alreadyDetached {
				return fmt.Errorf("hetzner: detach lock firewall %d: %w", lockFWID, rmErr)
			}
		}
		if rmErr == nil {
			if err := h.waitResponseActions(ctx, rmBody); err != nil {
				return fmt.Errorf("hetzner: wait detach lock firewall %d: %w", lockFWID, err)
			}
		}
		delStatus, _, delErr := h.doJSONWithStatus(ctx, http.MethodDelete, fmt.Sprintf("/firewalls/%d", lockFWID), nil)
		if delErr != nil && delStatus != http.StatusNotFound {
			return fmt.Errorf("hetzner: delete lock firewall %d: %w", lockFWID, delErr)
		}
		return nil
	}

	// Re-attach original firewalls before removing the lockdown firewall so the server is
	// never briefly exposed firewall-less. Account for BOTH LabelSelectedFirewalls (which
	// remain attached and consume Hetzner's 5-firewall-per-server quota) and the lock firewall
	// slot so re-attachment never trips firewall_resource_limit_exceeded.
	lockSlots := 0
	if lockFWID > 0 {
		lockSlots = 1
	}
	totalWithLock := len(snap.LabelSelectedFirewalls) + lockSlots + len(snap.DetachedFirewallIDs)
	if totalWithLock > maxFirewallsPerServer && lockFWID > 0 {
		freeBeforeLock := maxFirewallsPerServer - len(snap.LabelSelectedFirewalls) - lockSlots
		if freeBeforeLock < 0 {
			freeBeforeLock = 0
		}
		if freeBeforeLock > len(snap.DetachedFirewallIDs) {
			freeBeforeLock = len(snap.DetachedFirewallIDs)
		}
		for _, fwID := range snap.DetachedFirewallIDs[:freeBeforeLock] {
			if err := reattachFW(fwID); err != nil {
				return err
			}
		}
		if err := detachAndDeleteLock(); err != nil {
			return err
		}
		for _, fwID := range snap.DetachedFirewallIDs[freeBeforeLock:] {
			if err := reattachFW(fwID); err != nil {
				return err
			}
		}
	} else {
		for _, fwID := range snap.DetachedFirewallIDs {
			if err := reattachFW(fwID); err != nil {
				return err
			}
		}
		if err := detachAndDeleteLock(); err != nil {
			return err
		}
	}

	// Re-attach previously detached private networks.
	for _, netID := range snap.DetachedNetworkIDs {
		if netID <= 0 {
			continue
		}
		body, err := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/attach_to_network", map[string]any{
			"network": netID,
		})
		if err != nil {
			return fmt.Errorf("hetzner: re-attach private network %d: %w", netID, err)
		}
		if err := h.waitResponseActions(ctx, body); err != nil {
			return fmt.Errorf("hetzner: wait re-attach private network %d: %w", netID, err)
		}
	}

	h.snapMu.Lock()
	delete(h.lastSnapshots, id)
	h.snapMu.Unlock()
	return nil
}

func (h *Controller) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	id, err := h.instanceID(node)
	if err != nil {
		return "", err
	}
	desc := fmt.Sprintf("vigil-snapshot-%s-%s", common.SafeLabel(node.Name, id), time.Now().UTC().Format("20060102T150405Z"))
	body, err := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/create_image", map[string]any{
		"description": desc,
		"type":        "snapshot",
	})
	if err != nil {
		return "", err
	}
	var parsed struct {
		Image struct {
			ID int64 `json:"id"`
		} `json:"image"`
		Action *hetznerAction `json:"action"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("hetzner: decode snapshot response: %w", err)
	}
	if parsed.Action != nil {
		if err := h.waitAction(ctx, *parsed.Action); err != nil {
			return "", fmt.Errorf("hetzner: snapshot action failed: %w", err)
		}
	}
	if parsed.Image.ID != 0 {
		return strconv.FormatInt(parsed.Image.ID, 10), nil
	}
	if parsed.Action != nil && parsed.Action.ID != 0 {
		return fmt.Sprintf("action-%d", parsed.Action.ID), nil
	}
	return desc, nil
}

func (h *Controller) PowerOff(ctx context.Context, node core.NodeInfo) error {
	id, err := h.instanceID(node)
	if err != nil {
		return err
	}
	body, err := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/poweroff", nil)
	if err != nil {
		return err
	}
	return h.waitResponseActions(ctx, body)
}

func (h *Controller) Suspend(ctx context.Context, node core.NodeInfo) error {
	return fmt.Errorf("hetzner: suspend: %w (Hetzner Cloud does not support hypervisor suspend; ACPI shutdown can be ignored by root attackers — use FirewallLock or PowerOff)", common.ErrUnsupported)
}
