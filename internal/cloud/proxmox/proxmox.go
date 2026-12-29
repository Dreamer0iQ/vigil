// Package proxmox implements the Proxmox VE out-of-band kill-switch controller.
package proxmox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/config"
	"vigil/internal/core"
)

var (
	reProxmoxNode = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	reProxmoxNIC  = regexp.MustCompile(`^net[0-9]+$`)

	_ core.CloudController = (*Controller)(nil)
	_ core.CloudUnlocker   = (*Controller)(nil)
)

// Controller drives out-of-band NIC link-down / LXC firewall isolation, snapshots,
// stop, and suspend operations via the Proxmox VE REST API.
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

type lockSnapshot struct {
	Provider          string            `json:"provider"`
	PVENode           string            `json:"pve_node"`
	Kind              string            `json:"kind"`
	VMID              string            `json:"vmid"`
	PrevNICs          map[string]string `json:"prev_nics,omitempty"`
	AddedRuleComments []string          `json:"added_rule_comments,omitempty"`
	PrevFWOptions     map[string]any    `json:"prev_fw_options,omitempty"`
}

// New constructs a Proxmox VE controller with a hardened default HTTP client.
func New(cfg config.CloudConfig) (*Controller, error) {
	return NewWithClient(cfg, nil)
}

// NewWithClient constructs a Proxmox VE controller using client wrapped with
// hardened transport, TLS pinning/CA, redirect blocking, and netguard SSRF protection.
func NewWithClient(cfg config.CloudConfig, client *http.Client) (*Controller, error) {
	safeClient, err := common.EnsureSafeHTTPClientWithConfig(client, cfg, common.DefaultHTTPTimeout)
	if err != nil {
		return nil, err
	}
	return &Controller{
		cfg:              cfg,
		apiToken:         normalizeToken(cfg.APIToken),
		endpoint:         normalizeEndpoint(cfg.Endpoint),
		client:           safeClient,
		maxRetries:       common.DefaultMaxRetries,
		retryBaseBackoff: common.DefaultRetryBaseBackoff,
		pollInitial:      common.DefaultPollInitial,
		pollMax:          common.DefaultPollMax,
		lastSnapshots:    make(map[string]string),
	}, nil
}

func normalizeToken(raw string) string {
	tok := strings.TrimSpace(raw)
	const prefix = "pveapitoken="
	if len(tok) >= len(prefix) && strings.EqualFold(tok[:len(prefix)], prefix) {
		tok = strings.TrimSpace(tok[len(prefix):])
	}
	return tok
}

func normalizeEndpoint(raw string) string {
	ep := strings.TrimRight(strings.TrimSpace(raw), "/")
	const suffix = "/api2/json"
	if len(ep) >= len(suffix) && strings.EqualFold(ep[len(ep)-len(suffix):], suffix) {
		ep = strings.TrimRight(ep[:len(ep)-len(suffix)], "/")
	}
	return ep
}

func (p *Controller) ProviderName() string { return "proxmox" }

// LastLockSnapshot returns the most recent pre-lock snapshot JSON captured for instanceID.
func (p *Controller) LastLockSnapshot(instanceID string) string {
	p.snapMu.Lock()
	defer p.snapMu.Unlock()
	return p.lastSnapshots[strings.Trim(strings.TrimSpace(instanceID), "/")]
}

func (p *Controller) saveSnapshot(key, snapJSON string) {
	p.snapMu.Lock()
	if p.lastSnapshots == nil {
		p.lastSnapshots = make(map[string]string)
	}
	p.lastSnapshots[key] = snapJSON
	p.snapMu.Unlock()
}

// parseTargetString accepts "<node>/<kind>/<vmid>" (kind = qemu|lxc) or "<node>/<vmid>" (defaults to qemu).
func parseTargetString(raw string) (pveNode, kind, vmid string, err error) {
	raw = strings.Trim(strings.TrimSpace(raw), "/")
	parts := strings.Split(raw, "/")
	switch len(parts) {
	case 2:
		pveNode, kind, vmid = parts[0], "qemu", parts[1]
	case 3:
		pveNode, kind, vmid = parts[0], parts[1], parts[2]
	default:
		return "", "", "", fmt.Errorf("proxmox: invalid instance ID %q (expected node/vmid or node/qemu|lxc/vmid)", raw)
	}
	if pveNode == "" || pveNode == "." || pveNode == ".." || !reProxmoxNode.MatchString(pveNode) {
		return "", "", "", fmt.Errorf("proxmox: invalid node name %q in instance ID %q", pveNode, raw)
	}
	if kind != "qemu" && kind != "lxc" {
		return "", "", "", fmt.Errorf("proxmox: invalid guest kind %q in instance ID %q", kind, raw)
	}
	if !common.ReNumericID.MatchString(vmid) {
		return "", "", "", fmt.Errorf("proxmox: invalid numeric vmid %q in instance ID %q", vmid, raw)
	}
	return pveNode, kind, vmid, nil
}

func (p *Controller) parseTarget(node core.NodeInfo) (pveNode, kind, vmid string, err error) {
	raw := strings.TrimSpace(node.CloudInstanceID)
	if raw == "" {
		raw = strings.TrimSpace(p.cfg.InstanceID)
	}
	return parseTargetString(raw)
}

func (p *Controller) doJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	if p.endpoint == "" {
		return nil, fmt.Errorf("proxmox: %w (missing endpoint)", common.ErrNotConfigured)
	}
	if p.apiToken == "" {
		return nil, fmt.Errorf("proxmox: %w (missing api_token)", common.ErrNotConfigured)
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("proxmox: marshal request: %w", err)
		}
	}
	resp, respBody, err := common.DoHTTPWithRetry(ctx, p.client, func() (*http.Request, error) {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, p.endpoint+path, reader)
		if reqErr != nil {
			return nil, fmt.Errorf("proxmox: build request: %w", reqErr)
		}
		req.Header.Set("Authorization", "PVEAPIToken="+p.apiToken)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}, true, p.maxRetries, p.retryBaseBackoff)
	if err != nil {
		return nil, fmt.Errorf("proxmox %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := common.SanitizeBody(respBody, p.apiToken)
		statusText := strings.TrimSpace(resp.Status)
		if statusText == "" {
			statusText = strconv.Itoa(resp.StatusCode)
		}
		if msg != "" {
			return nil, fmt.Errorf("proxmox %s %s: HTTP %s: %s", method, path, statusText, msg)
		}
		return nil, fmt.Errorf("proxmox %s %s: HTTP %s", method, path, statusText)
	}
	return respBody, nil
}

func isMissingConfigErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "configuration file") ||
		strings.Contains(lower, "no such file")
}

func (p *Controller) locateMigratedNode(ctx context.Context, kind, vmid, currentNode string) (string, error) {
	body, err := p.doJSON(ctx, http.MethodGet, "/api2/json/cluster/resources?type=vm", nil)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Data []struct {
			VMID any    `json:"vmid"`
			Node string `json:"node"`
			Type string `json:"type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("proxmox decode cluster resources: %w", err)
	}
	for _, item := range parsed.Data {
		var itemVMID string
		switch v := item.VMID.(type) {
		case float64:
			itemVMID = strconv.FormatInt(int64(v), 10)
		case string:
			itemVMID = strings.TrimSpace(v)
		}
		if itemVMID != vmid {
			continue
		}
		if item.Type != "" && !strings.EqualFold(item.Type, kind) {
			continue
		}
		nodeName := strings.TrimSpace(item.Node)
		if nodeName != "" && nodeName != currentNode && reProxmoxNode.MatchString(nodeName) {
			return nodeName, nil
		}
	}
	return "", fmt.Errorf("proxmox: guest %s/%s not found on another cluster node", kind, vmid)
}

func (p *Controller) withMigrationFallback(ctx context.Context, pveNode, kind, vmid string, fn func(node string) error) (string, error) {
	err := fn(pveNode)
	if err == nil || !isMissingConfigErr(err) {
		return pveNode, err
	}
	newNode, locErr := p.locateMigratedNode(ctx, kind, vmid, pveNode)
	if locErr != nil {
		return pveNode, err
	}
	slog.Info("proxmox: detected live-migrated guest; retrying on new cluster node",
		"kind", kind, "vmid", vmid, "old_node", pveNode, "new_node", newNode)
	return newNode, fn(newNode)
}

func (p *Controller) waitTask(ctx context.Context, pveNode, upid string) error {
	upid = strings.TrimSpace(upid)
	if upid == "" || !strings.HasPrefix(upid, "UPID:") {
		return nil
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/tasks/%s/status", pveNode, url.PathEscape(upid))
	err := common.PollWithBackoff(ctx, p.pollInitial, p.pollMax, func() (bool, error) {
		body, err := p.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return false, fmt.Errorf("proxmox poll task %s: %w", upid, err)
		}
		var parsed struct {
			Data struct {
				Status     string `json:"status"`
				ExitStatus string `json:"exitstatus"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return false, fmt.Errorf("proxmox decode task status %s: %w", upid, err)
		}
		switch strings.ToLower(strings.TrimSpace(parsed.Data.Status)) {
		case "stopped":
			if parsed.Data.ExitStatus == "OK" {
				return true, nil
			}
			return false, fmt.Errorf("proxmox task %s failed: exitstatus=%q", upid, parsed.Data.ExitStatus)
		case "", "running":
			return false, nil
		default:
			return false, fmt.Errorf("proxmox task %s unexpected status %q", upid, parsed.Data.Status)
		}
	})
	if err != nil {
		if ctx.Err() != nil && err == ctx.Err() {
			return fmt.Errorf("proxmox wait task %s: %w", upid, err)
		}
		return err
	}
	return nil
}

func setNICParam(nicCfg, key, val string) string {
	parts := strings.Split(nicCfg, ",")
	out := make([]string, 0, len(parts)+1)
	found := false
	prefix := strings.ToLower(key) + "="
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(part), prefix) {
			if !found {
				out = append(out, key+"="+val)
				found = true
			}
			continue
		}
		out = append(out, part)
	}
	if !found {
		out = append(out, key+"="+val)
	}
	return strings.Join(out, ",")
}

func boolEnabled(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case float64:
		return val != 0
	case int:
		return val != 0
	case string:
		s := strings.ToLower(strings.TrimSpace(val))
		return s == "1" || s == "true" || s == "yes" || s == "on"
	default:
		return false
	}
}

func (p *Controller) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	_, err := p.FirewallLockWithSnapshot(ctx, node)
	return err
}

// FirewallLockWithSnapshot isolates a Proxmox guest:
//   - For QEMU VMs: fetches .../qemu/{vmid}/config and sets link_down=1 on all net<N> NICs
//     (true L2 disconnect killing established TCP sessions regardless of cluster firewall).
//   - For LXC containers: verifies Datacenter firewall is enabled, ensures firewall=1 on every
//     net<N> NIC, sets DROP policies, and inserts top-priority (pos:0) IN DROP & OUT DROP rules.
//
// On any error after a mutation has occurred (e.g. partial LXC lock failure), the partial
// snapshot is still stored in lastSnapshots and returned alongside the error so
// FirewallUnlock can always recover cleanly.
func (p *Controller) FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return "", err
	}
	var (
		snap    lockSnapshot
		mutated bool
	)
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		mutated = false
		snap = lockSnapshot{
			Provider: "proxmox",
			PVENode:  curNode,
			Kind:     kind,
			VMID:     vmid,
			PrevNICs: make(map[string]string),
		}
		if kind == "qemu" {
			return p.lockQEMU(ctx, curNode, vmid, &snap, &mutated)
		}
		return p.lockLXC(ctx, curNode, vmid, &snap, &mutated)
	})
	if err != nil {
		if mutated {
			snap.PVENode = resolvedNode
			b, _ := json.Marshal(snap)
			snapJSON := string(b)
			p.saveSnapshot(fmt.Sprintf("%s/%s/%s", pveNode, kind, vmid), snapJSON)
			if resolvedNode != pveNode {
				p.saveSnapshot(fmt.Sprintf("%s/%s/%s", resolvedNode, kind, vmid), snapJSON)
			}
			return snapJSON, err
		}
		return "", err
	}
	snap.PVENode = resolvedNode
	b, _ := json.Marshal(snap)
	snapJSON := string(b)
	p.saveSnapshot(fmt.Sprintf("%s/%s/%s", pveNode, kind, vmid), snapJSON)
	if resolvedNode != pveNode {
		p.saveSnapshot(fmt.Sprintf("%s/%s/%s", resolvedNode, kind, vmid), snapJSON)
	}
	return snapJSON, nil
}

func (p *Controller) lockQEMU(ctx context.Context, pveNode, vmid string, snap *lockSnapshot, mutated *bool) error {
	cfgPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%s/config", pveNode, vmid)
	body, err := p.doJSON(ctx, http.MethodGet, cfgPath, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("proxmox decode qemu config %s/%s: %w", pveNode, vmid, err)
	}
	updates := make(map[string]any)
	for k, v := range parsed.Data {
		if !reProxmoxNIC.MatchString(k) {
			continue
		}
		nicVal, ok := v.(string)
		if !ok || strings.TrimSpace(nicVal) == "" {
			continue
		}
		snap.PrevNICs[k] = nicVal
		updates[k] = setNICParam(nicVal, "link_down", "1")
	}
	if len(updates) == 0 {
		return fmt.Errorf("proxmox qemu %s/%s: no net<N> interfaces found to disconnect", pveNode, vmid)
	}
	if _, err = p.doJSON(ctx, http.MethodPut, cfgPath, updates); err != nil {
		return err
	}
	if mutated != nil {
		*mutated = true
	}
	return nil
}

func (p *Controller) lockLXC(ctx context.Context, pveNode, vmid string, snap *lockSnapshot, mutated *bool) error {
	// 1. Verify Datacenter firewall is enabled (disabled by default on Proxmox VE).
	dcBody, err := p.doJSON(ctx, http.MethodGet, "/api2/json/cluster/firewall/options", nil)
	if err != nil {
		return fmt.Errorf("proxmox lxc %s/%s: check datacenter firewall options: %w", pveNode, vmid, err)
	}
	var dcOpts struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(dcBody, &dcOpts); err != nil {
		return fmt.Errorf("proxmox decode cluster firewall options: %w", err)
	}
	if !boolEnabled(dcOpts.Data["enable"]) {
		return fmt.Errorf("proxmox lxc %s/%s: datacenter firewall is disabled (/cluster/firewall/options enable=0); LXC firewall lock would not be enforced", pveNode, vmid)
	}

	// 2. Read container config and prior firewall options BEFORE mutating state so
	//    partial snapshots always contain complete pre-lock recovery metadata.
	cfgPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/config", pveNode, vmid)
	cfgBody, err := p.doJSON(ctx, http.MethodGet, cfgPath, nil)
	if err != nil {
		return err
	}
	var cfgParsed struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(cfgBody, &cfgParsed); err != nil {
		return fmt.Errorf("proxmox decode lxc config %s/%s: %w", pveNode, vmid, err)
	}
	nicUpdates := make(map[string]any)
	for k, v := range cfgParsed.Data {
		if !reProxmoxNIC.MatchString(k) {
			continue
		}
		nicVal, ok := v.(string)
		if !ok || strings.TrimSpace(nicVal) == "" {
			continue
		}
		snap.PrevNICs[k] = nicVal
		updated := setNICParam(nicVal, "firewall", "1")
		if updated != nicVal {
			nicUpdates[k] = updated
		}
	}

	fwOptsPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/options", pveNode, vmid)
	if prevBody, prevErr := p.doJSON(ctx, http.MethodGet, fwOptsPath, nil); prevErr == nil {
		var prevParsed struct {
			Data map[string]any `json:"data"`
		}
		if json.Unmarshal(prevBody, &prevParsed) == nil && len(prevParsed.Data) > 0 {
			snap.PrevFWOptions = prevParsed.Data
		}
	}

	// 3. Ensure firewall=1 on every net<N> interface in container config.
	if len(nicUpdates) > 0 {
		if _, err := p.doJSON(ctx, http.MethodPut, cfgPath, nicUpdates); err != nil {
			return fmt.Errorf("proxmox lxc %s/%s: enable per-NIC firewall: %w", pveNode, vmid, err)
		}
		if mutated != nil {
			*mutated = true
		}
	}

	// 4. Enable LXC firewall and set DROP policies.
	if _, err := p.doJSON(ctx, http.MethodPut, fwOptsPath, map[string]any{
		"enable":     1,
		"policy_in":  "DROP",
		"policy_out": "DROP",
	}); err != nil {
		return err
	}
	if mutated != nil {
		*mutated = true
	}

	// 5. Insert top-priority (pos:0) OUT DROP and IN DROP rules ahead of any pre-existing rules/security groups.
	//    Record each comment immediately upon insertion so a failure on the second rule still preserves
	//    the exact rules that must be removed on FirewallUnlock.
	rulesPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/rules", pveNode, vmid)
	for _, rule := range []map[string]any{
		{"type": "out", "action": "DROP", "enable": 1, "pos": 0, "comment": "vigil-lock-out"},
		{"type": "in", "action": "DROP", "enable": 1, "pos": 0, "comment": "vigil-lock-in"},
	} {
		if _, err := p.doJSON(ctx, http.MethodPost, rulesPath, rule); err != nil {
			return fmt.Errorf("proxmox lxc %s/%s: insert %s DROP rule: %w", pveNode, vmid, rule["type"], err)
		}
		if mutated != nil {
			*mutated = true
		}
		if comment, ok := rule["comment"].(string); ok && comment != "" {
			snap.AddedRuleComments = append(snap.AddedRuleComments, comment)
		}
	}
	return nil
}

// FirewallUnlock reverses Proxmox FirewallLock (restoring link_down=0 on QEMU NICs
// or deleting Vigil's top-priority LXC DROP rules and restoring prior options/NICs).
func (p *Controller) FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error {
	rawSnap := strings.TrimSpace(snapshotJSON)
	if rawSnap == "" {
		rawSnap = p.LastLockSnapshot(instanceID)
	}
	var snap lockSnapshot
	if rawSnap != "" {
		if err := json.Unmarshal([]byte(rawSnap), &snap); err != nil {
			return fmt.Errorf("proxmox: invalid unlock snapshot JSON: %w", err)
		}
	}

	var pveNode, kind, vmid string
	var err error
	if strings.TrimSpace(instanceID) != "" {
		pveNode, kind, vmid, err = parseTargetString(instanceID)
		if err != nil {
			return err
		}
	} else if snap.PVENode != "" && snap.Kind != "" && snap.VMID != "" {
		pveNode, kind, vmid = snap.PVENode, snap.Kind, snap.VMID
	} else {
		pveNode, kind, vmid, err = parseTargetString(p.cfg.InstanceID)
		if err != nil {
			return err
		}
	}
	canonicalKey := fmt.Sprintf("%s/%s/%s", pveNode, kind, vmid)
	if rawSnap == "" {
		if cached := p.LastLockSnapshot(canonicalKey); cached != "" {
			if err := json.Unmarshal([]byte(cached), &snap); err != nil {
				return fmt.Errorf("proxmox: invalid unlock snapshot JSON: %w", err)
			}
		}
	}

	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		if kind == "qemu" {
			return p.unlockQEMU(ctx, curNode, vmid, snap)
		}
		return p.unlockLXC(ctx, curNode, vmid, snap)
	})
	if err != nil {
		return err
	}
	p.snapMu.Lock()
	delete(p.lastSnapshots, canonicalKey)
	if resolvedNode != pveNode {
		delete(p.lastSnapshots, fmt.Sprintf("%s/%s/%s", resolvedNode, kind, vmid))
	}
	p.snapMu.Unlock()
	return nil
}

func (p *Controller) unlockQEMU(ctx context.Context, pveNode, vmid string, snap lockSnapshot) error {
	cfgPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%s/config", pveNode, vmid)
	updates := make(map[string]any)
	if len(snap.PrevNICs) > 0 {
		for k, orig := range snap.PrevNICs {
			if reProxmoxNIC.MatchString(k) {
				updates[k] = setNICParam(orig, "link_down", "0")
			}
		}
	} else {
		body, err := p.doJSON(ctx, http.MethodGet, cfgPath, nil)
		if err != nil {
			return err
		}
		var parsed struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return fmt.Errorf("proxmox decode qemu config %s/%s: %w", pveNode, vmid, err)
		}
		for k, v := range parsed.Data {
			if !reProxmoxNIC.MatchString(k) {
				continue
			}
			nicVal, ok := v.(string)
			if !ok || strings.TrimSpace(nicVal) == "" {
				continue
			}
			updates[k] = setNICParam(nicVal, "link_down", "0")
		}
	}
	if len(updates) == 0 {
		return nil
	}
	_, err := p.doJSON(ctx, http.MethodPut, cfgPath, updates)
	return err
}

func (p *Controller) unlockLXC(ctx context.Context, pveNode, vmid string, snap lockSnapshot) error {
	rulesPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/rules", pveNode, vmid)
	rulesBody, err := p.doJSON(ctx, http.MethodGet, rulesPath, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Data []struct {
			Pos     int    `json:"pos"`
			Comment string `json:"comment"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rulesBody, &parsed); err != nil {
		return fmt.Errorf("proxmox decode lxc firewall rules: %w", err)
	}
	wantComments := map[string]struct{}{
		"vigil-lock-in":  {},
		"vigil-lock-out": {},
	}
	for _, c := range snap.AddedRuleComments {
		if strings.TrimSpace(c) != "" {
			wantComments[c] = struct{}{}
		}
	}
	var toDelete []int
	for _, r := range parsed.Data {
		if _, ok := wantComments[r.Comment]; ok {
			toDelete = append(toDelete, r.Pos)
		}
	}
	// Delete from highest pos downward so indices of remaining rules do not shift.
	sort.Sort(sort.Reverse(sort.IntSlice(toDelete)))
	for _, pos := range toDelete {
		if _, err := p.doJSON(ctx, http.MethodDelete, fmt.Sprintf("%s/%d", rulesPath, pos), nil); err != nil {
			return fmt.Errorf("proxmox lxc %s/%s: delete lock rule pos %d: %w", pveNode, vmid, pos, err)
		}
	}

	if len(snap.PrevFWOptions) > 0 {
		restoreOpts := make(map[string]any)
		for _, k := range []string{"enable", "policy_in", "policy_out"} {
			if v, ok := snap.PrevFWOptions[k]; ok {
				restoreOpts[k] = v
			}
		}
		if len(restoreOpts) > 0 {
			fwOptsPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/options", pveNode, vmid)
			if _, err := p.doJSON(ctx, http.MethodPut, fwOptsPath, restoreOpts); err != nil {
				return err
			}
		}
	}

	if len(snap.PrevNICs) > 0 {
		nicRestore := make(map[string]any, len(snap.PrevNICs))
		for k, v := range snap.PrevNICs {
			if reProxmoxNIC.MatchString(k) {
				nicRestore[k] = v
			}
		}
		if len(nicRestore) > 0 {
			cfgPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/config", pveNode, vmid)
			if _, err := p.doJSON(ctx, http.MethodPut, cfgPath, nicRestore); err != nil {
				return err
			}
		}
	}
	return nil
}

func shortRandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UTC().UnixNano()%1000000, 16)
	}
	return hex.EncodeToString(b)
}

func (p *Controller) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return "", err
	}
	snapName := fmt.Sprintf("vigil-%d-%s", time.Now().UTC().Unix(), shortRandomHex(3))
	desc := fmt.Sprintf("vigil kill-switch snapshot for %s", common.SafeLabel(node.Name, vmid))
	payload := map[string]any{
		"snapname":    snapName,
		"description": desc,
	}
	if kind == "qemu" {
		payload["vmstate"] = 1
	}

	var upid string
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/snapshot", curNode, kind, vmid)
		body, reqErr := p.doJSON(ctx, http.MethodPost, path, payload)
		if reqErr != nil {
			return reqErr
		}
		var parsed struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			upid = strings.TrimSpace(parsed.Data)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if upid != "" {
		if err := p.waitTask(ctx, resolvedNode, upid); err != nil {
			return "", fmt.Errorf("proxmox snapshot %s: %w", snapName, err)
		}
		return snapName + " (" + upid + ")", nil
	}
	return snapName, nil
}

func (p *Controller) PowerOff(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	var upid string
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/status/stop", curNode, kind, vmid)
		body, reqErr := p.doJSON(ctx, http.MethodPost, path, nil)
		if reqErr != nil {
			return reqErr
		}
		var parsed struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			upid = strings.TrimSpace(parsed.Data)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return p.waitTask(ctx, resolvedNode, upid)
}

func (p *Controller) Suspend(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	if kind == "lxc" {
		return fmt.Errorf("proxmox: suspend lxc %s/%s: %w (LXC containers do not support suspend; use FirewallLock or PowerOff)", pveNode, vmid, common.ErrUnsupported)
	}
	var upid string
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/status/suspend", curNode, kind, vmid)
		body, reqErr := p.doJSON(ctx, http.MethodPost, path, nil)
		if reqErr != nil {
			return reqErr
		}
		var parsed struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			upid = strings.TrimSpace(parsed.Data)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return p.waitTask(ctx, resolvedNode, upid)
}
