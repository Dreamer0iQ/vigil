package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"vigil/internal/cloud"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
)

// NodeDeps wires dependencies required by NodeService.
type NodeDeps struct {
	GetConfig      func() *config.Config
	Store          func() core.Store
	Subsystems     func() *Subsystems
	Guard          func() *policy.Guard
	LocalCloudCtrl func() core.CloudController
	HubServer      func() *hub.Server
	RemoteDisp     func() core.HubDispatcher
	LocalNodeName  func() string

	// Optional shared work-window state (wired from App for backward compatibility).
	WorkMu        *sync.RWMutex
	WorkUntil     *time.Time
	NodeWorkUntil *map[string]time.Time
}

// NodeService manages node lookup, cloud controller bindings, identity re-pinning,
// unquarantine, fleet snapshots, on-demand scans, peer/infra IP checks, and
// fleet/per-node deploy work windows.
type NodeService struct {
	deps          NodeDeps
	ownWorkMu     sync.RWMutex
	ownWorkUntil  time.Time
	ownNodeWindow map[string]time.Time
}

// NewNodeService constructs a NodeService with the supplied dependencies.
func NewNodeService(deps NodeDeps) *NodeService {
	return &NodeService{deps: deps}
}

func (s *NodeService) workState() (*sync.RWMutex, *time.Time, *map[string]time.Time) {
	if s.deps.WorkMu != nil && s.deps.WorkUntil != nil && s.deps.NodeWorkUntil != nil {
		return s.deps.WorkMu, s.deps.WorkUntil, s.deps.NodeWorkUntil
	}
	return &s.ownWorkMu, &s.ownWorkUntil, &s.ownNodeWindow
}

func (s *NodeService) localNodeName() string {
	if s != nil && s.deps.LocalNodeName != nil {
		return s.deps.LocalNodeName()
	}
	return ""
}

func (s *NodeService) hubServer() *hub.Server {
	if s != nil && s.deps.HubServer != nil {
		return s.deps.HubServer()
	}
	return nil
}

// RemoteHub returns the active HubDispatcher (either explicit test/custom dispatcher or *hub.Server).
func (s *NodeService) RemoteHub() core.HubDispatcher {
	if s == nil {
		return nil
	}
	if s.deps.RemoteDisp != nil {
		if d := s.deps.RemoteDisp(); d != nil {
			return d
		}
	}
	if srv := s.hubServer(); srv != nil {
		return srv
	}
	return nil
}

// IsRemoteNode reports whether nodeID targets an enrolled remote node rather than the local host.
func (s *NodeService) IsRemoteNode(nodeID string) bool {
	return s.RemoteHub() != nil && nodeID != "" && nodeID != s.localNodeName()
}

// ResolveNodeInfoScoped resolves node metadata from Store and Hub config bindings,
// returning whether the node represents the local host (enrolled nodes with a pinned
// Ed25519 PubKeyFP are never treated as local).
func (s *NodeService) ResolveNodeInfoScoped(ctx context.Context, nodeID string) (core.NodeInfo, bool) {
	var c config.Config
	if s != nil && s.deps.GetConfig != nil {
		if cfg := s.deps.GetConfig(); cfg != nil {
			c = *cfg
		}
	}

	trimmedID := strings.TrimSpace(nodeID)
	localName := strings.TrimSpace(c.NodeName)
	matchesLocal := trimmedID == "" || trimmedID == "local" || (localName != "" && trimmedID == localName)

	var st core.Store
	if s != nil && s.deps.Store != nil {
		st = s.deps.Store()
	}
	if trimmedID != "" && st != nil {
		if n, err := st.GetNode(ctx, trimmedID); err == nil && n != nil {
			out := *n
			// An enrolled remote node carries a pinned Ed25519 PubKeyFP and must NEVER
			// be treated as the local Hub host even if its ID matches localName.
			isLocal := matchesLocal && strings.TrimSpace(out.PubKeyFP) == ""
			if b, ok := lookupNodeCloudBinding(c.Hub.NodeCloudBindings, out.ID); ok {
				if strings.TrimSpace(out.CloudProvider) == "" && strings.TrimSpace(b.Provider) != "" {
					out.CloudProvider = strings.ToLower(strings.TrimSpace(b.Provider))
				}
				if strings.TrimSpace(out.CloudInstanceID) == "" && strings.TrimSpace(b.InstanceID) != "" {
					out.CloudInstanceID = strings.TrimSpace(b.InstanceID)
				}
			}
			return out, isLocal
		}
	}
	if !matchesLocal {
		out := core.NodeInfo{ID: trimmedID, Name: trimmedID}
		if b, ok := lookupNodeCloudBinding(c.Hub.NodeCloudBindings, trimmedID); ok {
			out.CloudProvider = strings.ToLower(strings.TrimSpace(b.Provider))
			out.CloudInstanceID = strings.TrimSpace(b.InstanceID)
		}
		return out, false
	}
	return core.NodeInfo{
		ID:              trimmedID,
		Name:            c.NodeName,
		CloudProvider:   c.Cloud.Provider,
		CloudInstanceID: c.Cloud.InstanceID,
	}, true
}

// ResolveNodeInfo resolves NodeInfo for nodeID.
func (s *NodeService) ResolveNodeInfo(ctx context.Context, nodeID string) core.NodeInfo {
	n, _ := s.ResolveNodeInfoScoped(ctx, nodeID)
	return n
}

// CloudForNode returns the scoped CloudController for node.
func (s *NodeService) CloudForNode(node core.NodeInfo) core.CloudController {
	localName := strings.TrimSpace(s.localNodeName())
	trimmedID := strings.TrimSpace(node.ID)
	// Enrolled remote nodes carry PubKeyFP and must NEVER inherit local Hub identity.
	isLocal := strings.TrimSpace(node.PubKeyFP) == "" &&
		(trimmedID == "" || trimmedID == "local" || (localName != "" && trimmedID == localName))
	return s.CloudForNodeScoped(node, isLocal)
}

// CloudForNodeScoped builds a CloudController enforcing remote-node isolation invariants:
// Hub host InstanceID/FirewallID are cleared for remote nodes, bindings are keyed strictly
// by immutable node.ID, unbound remote nodes return noopController, and cross-provider
// credentials are never leaked.
func (s *NodeService) CloudForNodeScoped(node core.NodeInfo, isLocal bool) core.CloudController {
	var nodeCloudCfg config.CloudConfig
	var hubProv string
	var binding config.CloudBindingConfig
	var hasBinding bool
	if s != nil && s.deps.GetConfig != nil {
		if cfg := s.deps.GetConfig(); cfg != nil {
			nodeCloudCfg = cfg.Cloud
			hubProv = strings.ToLower(strings.TrimSpace(cfg.Cloud.Provider))
			if !isLocal {
				binding, hasBinding = lookupNodeCloudBinding(cfg.Hub.NodeCloudBindings, node.ID)
			}
		}
	}

	isRemote := !isLocal
	prov := strings.ToLower(strings.TrimSpace(node.CloudProvider))
	dbID := strings.TrimSpace(node.CloudInstanceID)
	boundProv := strings.ToLower(strings.TrimSpace(binding.Provider))
	boundID := strings.TrimSpace(binding.InstanceID)

	if isRemote {
		nodeCloudCfg.InstanceID = ""
		nodeCloudCfg.FirewallID = ""
		nodeCloudCfg.FirewallScopedOverride = false

		if prov == "" && hasBinding {
			prov = boundProv
			if prov == "" && boundID != "" {
				prov = hubProv
			}
		}
		effID := dbID
		if effID == "" && hasBinding {
			effID = boundID
		}
		if prov == "" || prov == "none" || prov == "noop" {
			return cloud.New(config.CloudConfig{Provider: "none"})
		}
		if prov != "webhook" && effID == "" {
			return cloud.New(config.CloudConfig{Provider: "none"})
		}
		if prov != hubProv {
			nodeCloudCfg.APIToken = ""
			nodeCloudCfg.Endpoint = ""
			nodeCloudCfg.WebhookURL = ""
			nodeCloudCfg.WebhookSecret = ""
			nodeCloudCfg.WebhookHeaders = nil
		}
		nodeCloudCfg.Provider = prov
		ctrl := cloud.New(nodeCloudCfg)
		if hasBinding && (boundProv != "" || boundID != "") {
			bc := &boundCloudController{
				CloudController: ctrl,
				provider:        prov,
				instanceID:      boundID,
			}
			if u, ok := ctrl.(cloudLockUnlocker); ok {
				return &boundUnlockableCloudController{
					boundCloudController: bc,
					unlocker:             u,
				}
			}
			return bc
		}
		return ctrl
	}

	if prov != "" && prov != "none" && prov != "noop" {
		if prov != hubProv {
			nodeCloudCfg.APIToken = ""
			nodeCloudCfg.Endpoint = ""
			nodeCloudCfg.WebhookURL = ""
			nodeCloudCfg.WebhookSecret = ""
			nodeCloudCfg.WebhookHeaders = nil
		}
		nodeCloudCfg.Provider = prov
		return cloud.New(nodeCloudCfg)
	}
	if s != nil && s.deps.LocalCloudCtrl != nil {
		return s.deps.LocalCloudCtrl()
	}
	return nil
}

// SyncCloudBinding propagates operator-updated cloud bindings into the live Hub server cache.
func (s *NodeService) SyncCloudBinding(nodeID, provider, instanceID string) {
	if srv := s.hubServer(); srv != nil {
		srv.SyncNodeCloudBinding(nodeID, provider, instanceID)
	}
}

// RePinNode explicitly re-pins a remote node's binary SHA-256 and clears tamper quarantine.
func (s *NodeService) RePinNode(ctx context.Context, nodeID, newBinarySHA256 string) (core.NodeInfo, error) {
	srv := s.hubServer()
	if srv == nil {
		return core.NodeInfo{}, errors.New("hub server unavailable for node re-pin")
	}
	return srv.RePinNode(ctx, nodeID, newBinarySHA256)
}

// UnquarantineNode explicitly clears a remote node's quarantined tampered status.
func (s *NodeService) UnquarantineNode(ctx context.Context, nodeID string) error {
	srv := s.hubServer()
	if srv == nil {
		return errors.New("hub server unavailable for node unquarantine")
	}
	return srv.UnquarantineNode(ctx, nodeID)
}

// CollectSnapshot assembles a point-in-time NodeSnapshot for the local node.
func (s *NodeService) CollectSnapshot(ctx context.Context, nodeID string) *core.NodeSnapshot {
	var sub *Subsystems
	if s != nil && s.deps.Subsystems != nil {
		sub = s.deps.Subsystems()
	}
	return collectNodeSnapshot(ctx, firstNonEmpty(strings.TrimSpace(nodeID), s.localNodeName()), sub)
}

// ListFleetSnapshots returns the latest stored NodeSnapshots keyed by node ID.
func (s *NodeService) ListFleetSnapshots(ctx context.Context) (map[string]core.NodeSnapshot, error) {
	if s == nil || s.deps.Store == nil {
		return nil, errors.New("store unavailable")
	}
	st := s.deps.Store()
	if st == nil {
		return nil, errors.New("store unavailable")
	}
	return st.ListLatestNodeSnapshots(ctx)
}

// ScanNode triggers an immediate collector scan on the local host or a remote enrolled node.
func (s *NodeService) ScanNode(ctx context.Context, nodeID string) error {
	if s == nil {
		return errors.New("node service unavailable")
	}
	nodeID = strings.TrimSpace(nodeID)
	localName := s.localNodeName()
	if nodeID == "" || nodeID == "local" || nodeID == localName {
		var sub *Subsystems
		if s.deps.Subsystems != nil {
			sub = s.deps.Subsystems()
		}
		if sub == nil || sub.Manager == nil {
			return errors.New("collector manager unavailable")
		}
		sub.Manager.CollectOnce(ctx)
		localID := firstNonEmpty(localName, "local")
		if sub.Store != nil {
			snap := collectNodeSnapshot(ctx, localID, sub)
			snap.CollectedAt = time.Now().UTC()
			_ = sub.Store.SaveNodeSnapshot(ctx, snap)
		}
		return nil
	}
	disp := s.RemoteHub()
	if disp == nil {
		return fmt.Errorf("hub dispatcher unavailable for remote scan on %q", nodeID)
	}
	resp, err := disp.DispatchCommand(ctx, nodeID, core.CommandRequest{
		ID:     newIncidentID(),
		NodeID: nodeID,
		Action: "scan",
		Params: map[string]any{},
	})
	if err != nil {
		return fmt.Errorf("remote scan on %s: %w", nodeID, err)
	}
	if resp == nil || !resp.OK {
		errMsg := "remote scan failed"
		if resp != nil {
			errMsg = firstNonEmpty(resp.Error, firstNonEmpty(resp.Output, errMsg))
		}
		return fmt.Errorf("remote scan on %s: %s", nodeID, errMsg)
	}
	return nil
}

// IsKnownPeerOrInfraIP reports whether ip belongs to static owner/infra config
// or any known fleet peer node, dynamically seeding PolicyGuard as peers appear.
func (s *NodeService) IsKnownPeerOrInfraIP(ctx context.Context, ip string) bool {
	if s == nil {
		return false
	}
	canon := extractIPFromRemoteAddr(ip)
	if canon == "" {
		return false
	}
	var guard *policy.Guard
	if s.deps.Guard != nil {
		guard = s.deps.Guard()
	}
	if guard != nil {
		if g, ok := interface{}(guard).(interface{ IsStaticOwnerOrInfraIP(string) bool }); ok {
			if g.IsStaticOwnerOrInfraIP(canon) {
				return true
			}
		}
	}
	var peerIPs []string
	if srv := s.hubServer(); srv != nil {
		for _, n := range srv.ListNodes() {
			if pip := extractIPFromRemoteAddr(n.RemoteAddr); pip != "" {
				peerIPs = append(peerIPs, pip)
			}
		}
	} else if s.deps.Store != nil {
		if st := s.deps.Store(); st != nil {
			qCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			nodes, err := st.ListNodes(qCtx)
			cancel()
			if err == nil {
				for _, n := range nodes {
					if pip := extractIPFromRemoteAddr(n.RemoteAddr); pip != "" {
						peerIPs = append(peerIPs, pip)
					}
				}
			}
		}
	}
	if len(peerIPs) > 0 && guard != nil {
		guard.AddProtectedInfraIPs(peerIPs...)
	}
	for _, pip := range peerIPs {
		if pip == canon {
			return true
		}
	}
	return false
}

// GetDeployPhase returns the current local deploy phase and fleet work window expiry.
func (s *NodeService) GetDeployPhase() (core.DeployPhase, time.Time) {
	mu, workUntil, _ := s.workState()
	mu.RLock()
	until := *workUntil
	mu.RUnlock()
	if s.deps.Subsystems != nil {
		if sub := s.deps.Subsystems(); sub != nil && sub.Services != nil {
			return sub.Services.Phase(), until
		}
	}
	if time.Now().UTC().Before(until) {
		return core.DeployDeploying, until
	}
	return core.DeployNormal, until
}

// DeployPhaseForNode returns the active deploy/work phase for nodeID.
func (s *NodeService) DeployPhaseForNode(nodeID string) core.DeployPhase {
	if p := s.RemoteWorkPhase(nodeID); p != core.DeployNormal {
		return p
	}
	if (nodeID == "" || nodeID == s.localNodeName()) && s.deps.Subsystems != nil {
		if sub := s.deps.Subsystems(); sub != nil && sub.Services != nil {
			return sub.Services.Phase()
		}
	}
	return core.DeployNormal
}

// RemoteWorkPhase checks fleet-wide and per-node work windows for nodeID.
func (s *NodeService) RemoteWorkPhase(nodeID string) core.DeployPhase {
	now := time.Now().UTC()
	mu, workUntil, nodeMap := s.workState()
	mu.RLock()
	defer mu.RUnlock()
	if now.Before(*workUntil) {
		return core.DeployDeploying
	}
	if nodeID != "" && *nodeMap != nil {
		if until, ok := (*nodeMap)[nodeID]; ok && now.Before(until) {
			return core.DeployDeploying
		}
	}
	return core.DeployNormal
}

// SetWorkWindow enables a fleet-wide deploy/work quiet window for dur.
func (s *NodeService) SetWorkWindow(dur time.Duration) (core.DeployPhase, time.Time) {
	dur = clampWorkWindowDuration(dur)
	until := time.Now().UTC().Add(dur)
	var sub *Subsystems
	if s.deps.Subsystems != nil {
		sub = s.deps.Subsystems()
	}
	if sub != nil && sub.Services != nil {
		sub.Services.SetDeployWindow(dur, "operator work window")
	}
	mu, workUntil, _ := s.workState()
	mu.Lock()
	*workUntil = until
	mu.Unlock()
	s.BroadcastWorkCommand("deploy", dur, "")
	if sub != nil && sub.Services != nil {
		return sub.Services.Phase(), until
	}
	return core.DeployDeploying, until
}

// SetNodeWorkWindow enables a deploy/work quiet window for a single node (or all nodes).
func (s *NodeService) SetNodeWorkWindow(nodeID string, dur time.Duration) time.Time {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == "*" || nodeID == "all" {
		_, until := s.SetWorkWindow(dur)
		return until
	}
	dur = clampWorkWindowDuration(dur)
	until := time.Now().UTC().Add(dur)
	if nodeID == s.localNodeName() && s.deps.Subsystems != nil {
		if sub := s.deps.Subsystems(); sub != nil && sub.Services != nil {
			sub.Services.SetDeployWindow(dur, "operator work window")
		}
	}
	mu, _, nodeMap := s.workState()
	mu.Lock()
	if *nodeMap == nil {
		*nodeMap = make(map[string]time.Time)
	}
	(*nodeMap)[nodeID] = until
	mu.Unlock()
	if s.IsRemoteNode(nodeID) {
		s.BroadcastWorkCommand("deploy", dur, nodeID)
	}
	return until
}

// ClearWorkWindow clears fleet-wide and per-node work windows.
func (s *NodeService) ClearWorkWindow() {
	if s.deps.Subsystems != nil {
		if sub := s.deps.Subsystems(); sub != nil && sub.Services != nil {
			sub.Services.ClearDeployWindow()
		}
	}
	mu, workUntil, nodeMap := s.workState()
	mu.Lock()
	*workUntil = time.Time{}
	*nodeMap = nil
	mu.Unlock()
	s.BroadcastWorkCommand("clear", 0, "")
}

// ClearNodeWorkWindow clears the work window for nodeID (or all nodes).
func (s *NodeService) ClearNodeWorkWindow(nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == "*" || nodeID == "all" {
		s.ClearWorkWindow()
		return
	}
	if nodeID == s.localNodeName() && s.deps.Subsystems != nil {
		if sub := s.deps.Subsystems(); sub != nil && sub.Services != nil {
			sub.Services.ClearDeployWindow()
		}
	}
	mu, _, nodeMap := s.workState()
	mu.Lock()
	if *nodeMap != nil {
		delete(*nodeMap, nodeID)
	}
	mu.Unlock()
	if s.IsRemoteNode(nodeID) {
		s.BroadcastWorkCommand("clear", 0, nodeID)
	}
}

// BroadcastWorkCommand sends deploy/clear work-window updates to online remote nodes.
func (s *NodeService) BroadcastWorkCommand(mode string, dur time.Duration, targetNode string) {
	srv := s.hubServer()
	if srv == nil {
		return
	}
	params := map[string]any{
		"mode":         mode,
		"duration_sec": int(dur.Seconds()),
	}
	dispatchOne := func(nodeID string) {
		go func(id string) {
			dCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := srv.DispatchCommand(dCtx, id, core.CommandRequest{
				ID:     newIncidentID(),
				NodeID: id,
				Action: "work",
				Params: params,
			}); err != nil {
				slog.Debug("remote work window dispatch skipped", "node", id, "mode", mode, "err", err)
			}
		}(nodeID)
	}
	if targetNode != "" {
		dispatchOne(targetNode)
		return
	}
	local := s.localNodeName()
	for _, n := range srv.ListNodes() {
		if n.ID == "" || n.ID == local || n.Status != core.NodeStatusOnline {
			continue
		}
		dispatchOne(n.ID)
	}
}
