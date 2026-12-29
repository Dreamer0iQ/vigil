package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

func (s *Server) cloudControllerForNode(node core.NodeInfo) core.CloudController {
	if s.deps.CloudForNodeFn != nil {
		if ctrl := s.deps.CloudForNodeFn(node); ctrl != nil {
			return ctrl
		}
	}
	return s.deps.CloudController
}

type nodeCloudRequest struct {
	Action          string  `json:"action"`
	Provider        *string `json:"provider"`
	CloudProvider   *string `json:"cloud_provider"`
	InstanceID      *string `json:"instance_id"`
	CloudInstanceID *string `json:"cloud_instance_id"`
}

func (r nodeCloudRequest) hasBindingFields() bool {
	return r.Provider != nil || r.CloudProvider != nil || r.InstanceID != nil || r.CloudInstanceID != nil
}

func (r nodeCloudRequest) resolvedBinding() (provider, instanceID string) {
	if r.Provider != nil {
		provider = *r.Provider
	} else if r.CloudProvider != nil {
		provider = *r.CloudProvider
	}
	if r.InstanceID != nil {
		instanceID = *r.InstanceID
	} else if r.CloudInstanceID != nil {
		instanceID = *r.CloudInstanceID
	}
	return strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(instanceID)
}

func isAllowedCloudProvider(provider string) bool {
	switch provider {
	case "", "hetzner", "proxmox", "webhook":
		return true
	default:
		return false
	}
}

func (s *Server) handleSetNodeCloudBinding(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	var req nodeCloudRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	s.applyNodeCloudBinding(w, r, nodeID, req)
}

func (s *Server) applyNodeCloudBinding(w http.ResponseWriter, r *http.Request, nodeID string, req nodeCloudRequest) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node id is required")
		return
	}
	provider, instanceID := req.resolvedBinding()
	if !isAllowedCloudProvider(provider) {
		writeError(w, http.StatusBadRequest, "invalid cloud provider (expected hetzner, proxmox, or webhook)")
		return
	}
	if provider == "" && instanceID != "" {
		writeError(w, http.StatusBadRequest, "provider is required when instance_id is set")
		return
	}
	if provider != "" && instanceID == "" {
		writeError(w, http.StatusBadRequest, "instance_id is required when provider is set")
		return
	}
	if provider != "" {
		if err := config.ValidateCloudInstanceID(provider, instanceID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if err := s.deps.Store.SetNodeCloudBinding(r.Context(), nodeID, provider, instanceID); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	if s.deps.OnNodeCloudBinding != nil {
		s.deps.OnNodeCloudBinding(nodeID, provider, instanceID)
	}

	node := core.NodeInfo{
		ID:              nodeID,
		Name:            nodeID,
		CloudProvider:   provider,
		CloudInstanceID: instanceID,
	}
	if updated, err := s.deps.Store.GetNode(r.Context(), nodeID); err == nil && updated != nil {
		node = *updated
	}

	params, _ := json.Marshal(map[string]any{
		"cloud_provider":    provider,
		"cloud_instance_id": instanceID,
	})
	auditWarn := s.saveAuditAction(r.Context(), &core.ActionRecord{
		ID:         newID("act"),
		NodeID:     node.ID,
		ActionType: "node_set_cloud",
		Target:     node.Name,
		ParamsJSON: string(params),
		Status:     core.ActionStatusApplied,
		CreatedAt:  time.Now().UTC(),
	})

	s.publish("node_updated", node.ID, "", node)
	resp := map[string]any{
		"ok":   true,
		"node": node,
	}
	if auditWarn != "" {
		resp["audit_warning"] = auditWarn
	}
	writeJSON(w, http.StatusOK, resp)
}

type cloudLockSnapshotter interface {
	FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error)
}

func (s *Server) handleNodeCloudAction(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	var req nodeCloudRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" && req.hasBindingFields() {
		s.applyNodeCloudBinding(w, r, nodeID, req)
		return
	}

	if s.deps.CloudController == nil && s.deps.CloudForNodeFn == nil {
		writeError(w, http.StatusNotImplemented, "cloud controller not configured")
		return
	}
	if action == "" {
		writeError(w, http.StatusBadRequest, "action is required")
		return
	}

	cfg := s.snapshotConfig()
	localName := strings.TrimSpace(cfg.NodeName)
	var target *core.NodeInfo
	for _, n := range s.collectNodes(r.Context()) {
		if n.ID == nodeID {
			copyNode := n
			target = &copyNode
			break
		}
	}
	if target == nil && (nodeID == "local" || (localName != "" && nodeID == localName)) {
		id := localName
		if id == "" {
			id = "local"
		}
		target = &core.NodeInfo{
			ID:              id,
			Name:            id,
			Status:          core.NodeStatusOnline,
			CloudProvider:   strings.ToLower(strings.TrimSpace(cfg.Cloud.Provider)),
			CloudInstanceID: strings.TrimSpace(cfg.Cloud.InstanceID),
		}
	} else if target != nil && (target.ID == "local" || (localName != "" && target.ID == localName)) {
		if strings.TrimSpace(target.CloudProvider) == "" {
			target.CloudProvider = strings.ToLower(strings.TrimSpace(cfg.Cloud.Provider))
		}
		if strings.TrimSpace(target.CloudInstanceID) == "" {
			target.CloudInstanceID = strings.TrimSpace(cfg.Cloud.InstanceID)
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}

	ctrl := s.cloudControllerForNode(*target)
	if ctrl == nil {
		writeError(w, http.StatusNotImplemented, "cloud controller not configured")
		return
	}

	var snapshotID string
	var lockSnapJSON string
	var err error
	switch action {
	case "firewall_lock":
		if snapCtrl, ok := ctrl.(cloudLockSnapshotter); ok {
			lockSnapJSON, err = snapCtrl.FirewallLockWithSnapshot(r.Context(), *target)
		} else {
			err = ctrl.FirewallLock(r.Context(), *target)
		}
	case "snapshot":
		snapshotID, err = ctrl.Snapshot(r.Context(), *target)
	case "power_off":
		err = ctrl.PowerOff(r.Context(), *target)
	case "suspend":
		err = ctrl.Suspend(r.Context(), *target)
	case "snap_off":
		snapshotID, err = ctrl.Snapshot(r.Context(), *target)
		if err == nil {
			err = ctrl.PowerOff(r.Context(), *target)
		}
	default:
		writeError(w, http.StatusBadRequest, "unsupported cloud action")
		return
	}

	status := core.ActionStatusApplied
	if err != nil {
		status = core.ActionStatusFailed
	}
	_, canUnlock := ctrl.(core.CloudUnlocker)
	now := time.Now().UTC()
	var undoExp *time.Time
	if action == "firewall_lock" && err == nil && canUnlock {
		exp := now.Add(24 * time.Hour)
		undoExp = &exp
	}
	var auditWarn string
	if s.deps.Store != nil {
		params, _ := json.Marshal(map[string]any{"provider": ctrl.ProviderName(), "action": action})
		snapJSON := strings.TrimSpace(lockSnapJSON)
		if snapJSON == "" {
			if action == "firewall_lock" {
				snapMap := map[string]any{"instance_id": target.CloudInstanceID}
				if !canUnlock {
					snapMap["reversible"] = false
					snapMap["non_reversible"] = true
				}
				snapBytes, _ := json.Marshal(snapMap)
				snapJSON = string(snapBytes)
			} else {
				snapBytes, _ := json.Marshal(map[string]any{"snapshot_id": snapshotID})
				snapJSON = string(snapBytes)
			}
		}
		auditWarn = s.saveAuditAction(r.Context(), &core.ActionRecord{
			ID:            newID("act"),
			NodeID:        target.ID,
			ActionType:    "cloud_" + action,
			Target:        target.Name,
			ParamsJSON:    string(params),
			SnapshotJSON:  snapJSON,
			Status:        status,
			UndoExpiresAt: undoExp,
			CreatedAt:     now,
		})
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}

	res := map[string]any{
		"ok":          true,
		"node_id":     target.ID,
		"action":      action,
		"provider":    ctrl.ProviderName(),
		"snapshot_id": snapshotID,
	}
	if auditWarn != "" {
		res["audit_warning"] = auditWarn
	}
	s.publish("cloud_action", target.ID, "", res)
	writeJSON(w, http.StatusOK, res)
}
