//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

var (
	rePinPrimaryTimeout  = 5 * time.Second
	rePinFallbackTimeout = 25 * time.Second
)

const offlinePendingBinaryTTL = 24 * time.Hour

func runNodes(cfgPath string, args []string) error {
	if len(args) == 0 {
		return runNodesList(cfgPath, nil)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	if isHelpFlag(sub) || sub == "help" {
		fmt.Fprintln(os.Stdout, "Usage: vigil nodes <subcommand> [args]")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Subcommands:")
		fmt.Fprintln(os.Stdout, "  ls [--json]                                                               List enrolled fleet nodes")
		fmt.Fprintln(os.Stdout, "  re-pin (<node-id> | --all) [--sha256 <hex>]                               Authorize planned node binary upgrade(s)")
		fmt.Fprintln(os.Stdout, "  unquarantine <node-id>                                                    Clear tamper quarantine and resolve tamper incidents")
		fmt.Fprintln(os.Stdout, "  set-cloud <node-id> --provider <hetzner|proxmox|webhook> --instance <id>  Bind Layer-4 cloud kill-switch target (or --clear)")
		return nil
	}
	switch sub {
	case "ls", "list":
		return runNodesList(cfgPath, args[1:])
	case "--json":
		return runNodesList(cfgPath, args)
	case "re-pin", "repin":
		return runNodesRePin(cfgPath, args[1:])
	case "unquarantine", "un-quarantine":
		return runNodesUnquarantine(cfgPath, args[1:])
	case "set-cloud", "setcloud":
		return runNodesSetCloud(cfgPath, args[1:])
	default:
		return fmt.Errorf("unknown nodes subcommand %q (usage: vigil nodes <ls|re-pin|unquarantine|set-cloud> <args>)", args[0])
	}
}

func runNodesList(cfgPath string, args []string) error {
	jsonOut := false
	for _, a := range args {
		switch strings.TrimSpace(a) {
		case "-h", "--help", "-help":
			fmt.Fprintln(os.Stdout, "Usage: vigil nodes [ls] [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "List fleet nodes enrolled on the local hub.")
			return nil
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil nodes [ls] [--json])", a)
		}
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("nodes ls must be run on the hub (current role=%s)", cfg.Role)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var nodes []core.NodeInfo
	dbStore, err := store.OpenTargetReadOnly(ctx, cfg.EffectiveDBTarget(), 2)
	if err != nil {
		return fmt.Errorf("load nodes from %s (%s): %w", dbDriverDisplayName(cfg.EffectiveDBDriver()), cfg.DisplayDBTarget(), err)
	}
	nodes, err = dbStore.ListNodes(ctx)
	_ = dbStore.Close()
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(nodes)
	}

	st := cli.NewStyler(os.Stdout)
	st.Header(os.Stdout, fmt.Sprintf("fleet nodes (%d)", len(nodes)))
	if len(nodes) == 0 {
		st.Info(os.Stdout, "no enrolled remote nodes")
		return nil
	}
	tw := cli.NewTable(os.Stdout)
	fmt.Fprintf(tw, "  ID\tNAME\tSTATUS\tUPTIME\tADDR\tCLOUD\n")
	for _, n := range nodes {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			cli.CleanTerm(n.ID),
			cli.CleanTerm(cli.NonEmptyStr(n.Name, n.ID)),
			cli.FormatNodeStatus(st, n.Status),
			cli.FormatUptimeShort(n.UptimeSec),
			cli.CleanTerm(cli.NonEmptyStr(n.RemoteAddr, "-")),
			cli.CleanTerm(cli.NonEmptyStr(n.CloudProvider, "-")))
	}
	_ = tw.Flush()
	return nil
}

type rePinStore interface {
	GetNode(ctx context.Context, id string) (*core.NodeInfo, error)
	UpsertNode(ctx context.Context, node *core.NodeInfo) error
	ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error)
	UpdateIncidentStatus(ctx context.Context, id, status string) error
	Close() error
}

type nodeLister interface {
	ListNodes(ctx context.Context) ([]core.NodeInfo, error)
}

var rePinStoreOpenFn = func(ctx context.Context, target string) (rePinStore, error) {
	return store.OpenTarget(ctx, target, 2)
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isNonBinaryTamperIncident(inc core.Incident, nodeID string) bool {
	fp := strings.TrimSpace(inc.Fingerprint)
	if fp == "log_tampering:"+nodeID || fp == "node_identity_tampered:"+nodeID {
		return true
	}
	return strings.HasPrefix(fp, "log_tampering:") || strings.HasPrefix(fp, "node_identity_tampered:")
}

// rePinNodeOffline updates a node's binary pin directly in the store when the
// hub daemon is unreachable. It strictly validates 64-hex SHA-256 values,
// stages PendingBinarySHA256 (24h TTL) for healthy already-pinned nodes to allow
// zero-alert rolling upgrades, resolves both open and resolving binary_sha256
// incidents, preserves NodeStatusTampered whenever any unresolved (including
// muted/ignored) non-binary tamper incident exists, and fails closed on DB error.
func rePinNodeOffline(ctx context.Context, dbStore rePinStore, nodeID, sha256Hex string) (*core.NodeInfo, int, bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, 0, false, fmt.Errorf("node_id is required")
	}
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex != "" && !isValidSHA256Hex(sha256Hex) {
		return nil, 0, false, fmt.Errorf("invalid --sha256 %q: expected 64-character hex string", sha256Hex)
	}

	node, err := dbStore.GetNode(ctx, nodeID)
	if err != nil {
		return nil, 0, false, fmt.Errorf("load node %s: %w", nodeID, err)
	}

	binFP := "binary_sha256:" + nodeID
	var binaryIncidentIDs []string
	seenInc := make(map[string]struct{})
	hasNonBinaryTamper := false

	for _, status := range []string{core.IncidentStatusOpen, core.IncidentStatusResolving, core.IncidentStatusMuted, core.IncidentStatusIgnored} {
		incs, lErr := dbStore.ListIncidents(ctx, core.IncidentFilter{
			NodeID: nodeID,
			Status: status,
		})
		if lErr != nil {
			// Fail closed: never clear NodeStatusTampered when incident lookup fails.
			return nil, 0, false, fmt.Errorf("refusing to re-pin node %s: list %s incidents failed: %w", nodeID, status, lErr)
		}
		for _, inc := range incs {
			if isNonBinaryTamperIncident(inc, nodeID) {
				hasNonBinaryTamper = true
			}
			if inc.Fingerprint == binFP && (status == core.IncidentStatusOpen || status == core.IncidentStatusResolving) {
				if _, dup := seenInc[inc.ID]; !dup {
					seenInc[inc.ID] = struct{}{}
					binaryIncidentIDs = append(binaryIncidentIDs, inc.ID)
				}
			}
		}
	}

	resolved := 0
	for _, incID := range binaryIncidentIDs {
		if uErr := dbStore.UpdateIncidentStatus(ctx, incID, core.IncidentStatusResolved); uErr != nil {
			// Fail closed: keep NodeStatusTampered intact if resolving a binary tamper incident fails.
			return nil, resolved, hasNonBinaryTamper, fmt.Errorf("refusing to clear tamper status for node %s: resolve incident %s: %w", nodeID, incID, uErr)
		}
		resolved++
	}

	now := time.Now().UTC()
	curPinned := strings.ToLower(strings.TrimSpace(node.BinarySHA256))
	if node.Status != core.NodeStatusTampered && curPinned != "" && sha256Hex != "" && sha256Hex != curPinned {
		until := now.Add(offlinePendingBinaryTTL)
		node.PendingBinarySHA256 = sha256Hex
		node.PendingBinaryUntil = &until
	} else {
		node.BinarySHA256 = sha256Hex
		node.PendingBinarySHA256 = ""
		node.PendingBinaryUntil = nil
	}
	if node.Status == core.NodeStatusTampered && !hasNonBinaryTamper {
		node.Status = core.NodeStatusOffline
	}
	node.UpdatedAt = now
	if err := dbStore.UpsertNode(ctx, node); err != nil {
		return nil, resolved, hasNonBinaryTamper, fmt.Errorf("update node %s: %w", nodeID, err)
	}
	return node, resolved, hasNonBinaryTamper, nil
}

func runNodesRePin(cfgPath string, args []string) error {
	var nodeID, sha256Hex string
	repinAll := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil nodes re-pin <node-id> [--sha256 <hex>]")
			fmt.Fprintln(os.Stdout, "       vigil nodes re-pin --all --sha256 <hex>")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Authorize a planned node binary upgrade on the hub (stages PendingBinarySHA256 for zero-alert rolling upgrades; clears pin if --sha256 is omitted).")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --all             Re-pin all enrolled nodes across the fleet")
			fmt.Fprintln(os.Stdout, "  --sha256 <hex>    Expected 64-character SHA-256 hex digest of the new node binary")
			return nil
		case a == "--all":
			repinAll = true
		case a == "--sha256" && i+1 < len(args):
			sha256Hex = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--sha256="):
			sha256Hex = strings.TrimSpace(strings.TrimPrefix(a, "--sha256="))
		case a == "--sha256":
			return fmt.Errorf("--sha256 requires a value")
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q (usage: vigil nodes re-pin (<node-id> | --all) [--sha256 <hex>])", a)
		case nodeID == "":
			nodeID = strings.TrimSpace(a)
		default:
			return fmt.Errorf("unexpected argument %q (usage: vigil nodes re-pin (<node-id> | --all) [--sha256 <hex>])", a)
		}
	}
	if repinAll && nodeID != "" {
		return fmt.Errorf("--all cannot be combined with a specific node ID (%q)", nodeID)
	}
	if !repinAll && nodeID == "" {
		return fmt.Errorf("usage: vigil nodes re-pin (<node-id> | --all) [--sha256 <hex>]")
	}
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex != "" && !isValidSHA256Hex(sha256Hex) {
		return fmt.Errorf("invalid --sha256 %q: expected 64-character hex string", sha256Hex)
	}

	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("nodes re-pin must be run on the hub (current role=%s)", cfg.Role)
	}

	if repinAll {
		st.Header(os.Stdout, "nodes re-pin  --all")
		return runNodesRePinAll(st, cfg, sha256Hex)
	}

	st.Header(os.Stdout, fmt.Sprintf("nodes re-pin  %s", nodeID))
	baseURL, dialAddr, client := localWebAPIClient(cfg, rePinPrimaryTimeout)
	webTok := resolveLocalWebToken(cfg)

	node, httpStatus, bodyText, reqErr := postSingleNodeRePin(baseURL, client, webTok, nodeID, sha256Hex, rePinPrimaryTimeout)
	if reqErr == nil {
		if httpStatus < 200 || httpStatus >= 300 {
			return fmt.Errorf("POST %s/api/nodes/%s/repin returned %d: %s", baseURL, url.PathEscape(nodeID), httpStatus, bodyText)
		}
		printRePinOutcome(st, nodeID, node, "", -1)
		return nil
	}

	// Hub daemon unreachable locally — fall back to updating the store directly with a fresh timeout.
	driverName := dbDriverDisplayName(cfg.EffectiveDBDriver())
	st.Info(os.Stdout, "hub daemon not reachable at %s; updating %s directly", dialAddr, driverName)
	fbCtx, fbCancel := context.WithTimeout(context.Background(), rePinFallbackTimeout)
	defer fbCancel()

	dbStore, pErr := rePinStoreOpenFn(fbCtx, cfg.EffectiveDBTarget())
	if pErr != nil {
		return fmt.Errorf("hub daemon unreachable (%v) and %s unavailable (%s): %w", reqErr, driverName, cfg.DisplayDBTarget(), pErr)
	}
	defer func() { _ = dbStore.Close() }()

	updated, resolved, keptTampered, err := rePinNodeOffline(fbCtx, dbStore, nodeID, sha256Hex)
	if err != nil {
		return err
	}
	if keptTampered && updated.Status == core.NodeStatusTampered {
		st.Warn(os.Stdout, "node %s remains status=tampered due to active non-binary tamper incident (log_tampering / node_identity_tampered)", nodeID)
	}
	printRePinOutcome(st, nodeID, *updated, driverName, resolved)
	return nil
}

func postSingleNodeRePin(baseURL string, client *http.Client, token, nodeID, sha256Hex string, timeout time.Duration) (core.NodeInfo, int, string, error) {
	endpoint := baseURL + "/api/nodes/" + url.PathEscape(nodeID) + "/repin"
	bodyMap := map[string]any{}
	if sha256Hex != "" {
		bodyMap["binary_sha256"] = sha256Hex
	}
	payload, _ := json.Marshal(bodyMap)

	httpCtx, httpCancel := context.WithTimeout(context.Background(), timeout)
	defer httpCancel()

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return core.NodeInfo{}, 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	resp, err := client.Do(req)
	if err != nil {
		return core.NodeInfo{}, 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = resp.Status
	}
	var result struct {
		OK   bool          `json:"ok"`
		Node core.NodeInfo `json:"node"`
	}
	_ = json.Unmarshal(body, &result)
	return result.Node, resp.StatusCode, msg, nil
}

func printRePinOutcome(st cli.Styler, nodeID string, node core.NodeInfo, offlineDriver string, resolved int) {
	where := ""
	if offlineDriver != "" {
		where = " in " + offlineDriver
	}
	resolvedNote := ""
	if resolved >= 0 {
		resolvedNote = fmt.Sprintf(", resolved %d incident(s)", resolved)
	}
	switch {
	case node.PendingBinarySHA256 != "":
		st.OK(os.Stdout, "node %s staged rolling upgrade%s pending_sha256=%s (current=%s, status=%s%s)",
			nodeID, where, node.PendingBinarySHA256, node.BinarySHA256, node.Status, resolvedNote)
	case node.BinarySHA256 != "":
		st.OK(os.Stdout, "node %s re-pinned%s to sha256=%s (status=%s%s)",
			nodeID, where, node.BinarySHA256, node.Status, resolvedNote)
	default:
		st.OK(os.Stdout, "node %s binary hash cleared%s (status=%s%s)",
			nodeID, where, node.Status, resolvedNote)
	}
}

func runNodesRePinAll(st cli.Styler, cfg *config.Config, sha256Hex string) error {
	baseURL, dialAddr, client := localWebAPIClient(cfg, rePinPrimaryTimeout)
	webTok := resolveLocalWebToken(cfg)

	listCtx, listCancel := context.WithTimeout(context.Background(), rePinPrimaryTimeout)
	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	listReq, err := http.NewRequestWithContext(listCtx, http.MethodGet, baseURL+"/api/nodes", nil)
	if err != nil {
		listCancel()
		return err
	}
	if webTok != "" {
		listReq.Header.Set("Authorization", "Bearer "+webTok)
	}
	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	listResp, listErr := client.Do(listReq)
	if listErr == nil {
		defer listCancel()
		body, _ := io.ReadAll(io.LimitReader(listResp.Body, 2<<20))
		_ = listResp.Body.Close()
		if listResp.StatusCode < 200 || listResp.StatusCode >= 300 {
			return fmt.Errorf("GET %s/api/nodes returned %d: %s", baseURL, listResp.StatusCode, strings.TrimSpace(string(body)))
		}
		var nodes []core.NodeInfo
		if jErr := json.Unmarshal(body, &nodes); jErr != nil {
			var wrapped struct {
				Nodes []core.NodeInfo `json:"nodes"`
			}
			if wErr := json.Unmarshal(body, &wrapped); wErr != nil {
				return fmt.Errorf("decode /api/nodes response: %w", jErr)
			}
			nodes = wrapped.Nodes
		}
		if len(nodes) == 0 {
			st.Info(os.Stdout, "no enrolled nodes found on hub")
			return nil
		}
		var errs []error
		succeeded := 0
		for _, n := range nodes {
			updated, status, msg, reqErr := postSingleNodeRePin(baseURL, client, webTok, n.ID, sha256Hex, rePinPrimaryTimeout)
			if reqErr != nil {
				errs = append(errs, fmt.Errorf("node %s: %w", n.ID, reqErr))
				continue
			}
			if status < 200 || status >= 300 {
				errs = append(errs, fmt.Errorf("node %s: HTTP %d: %s", n.ID, status, msg))
				continue
			}
			succeeded++
			printRePinOutcome(st, n.ID, updated, "", -1)
		}
		st.Info(os.Stdout, "bulk re-pin complete: %d/%d node(s) updated", succeeded, len(nodes))
		return errors.Join(errs...)
	}
	listCancel()

	// Offline DB fallback for bulk re-pin.
	driverName := dbDriverDisplayName(cfg.EffectiveDBDriver())
	st.Info(os.Stdout, "hub daemon not reachable at %s; updating all nodes in %s directly", dialAddr, driverName)
	fbCtx, fbCancel := context.WithTimeout(context.Background(), rePinFallbackTimeout)
	defer fbCancel()

	dbStore, pErr := rePinStoreOpenFn(fbCtx, cfg.EffectiveDBTarget())
	if pErr != nil {
		return fmt.Errorf("hub daemon unreachable (%v) and %s unavailable (%s): %w", listErr, driverName, cfg.DisplayDBTarget(), pErr)
	}
	defer func() { _ = dbStore.Close() }()

	lister, ok := dbStore.(nodeLister)
	if !ok {
		return errors.New("store does not support ListNodes for bulk re-pin")
	}
	nodes, err := lister.ListNodes(fbCtx)
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	if len(nodes) == 0 {
		st.Info(os.Stdout, "no enrolled nodes found in %s", driverName)
		return nil
	}

	var errs []error
	succeeded := 0
	for _, n := range nodes {
		updated, resolved, keptTampered, rErr := rePinNodeOffline(fbCtx, dbStore, n.ID, sha256Hex)
		if rErr != nil {
			errs = append(errs, fmt.Errorf("node %s: %w", n.ID, rErr))
			continue
		}
		if keptTampered && updated.Status == core.NodeStatusTampered {
			st.Warn(os.Stdout, "node %s remains status=tampered due to active non-binary tamper incident", n.ID)
		}
		succeeded++
		printRePinOutcome(st, n.ID, *updated, driverName, resolved)
	}
	st.Info(os.Stdout, "bulk re-pin complete in %s: %d/%d node(s) updated", driverName, succeeded, len(nodes))
	return errors.Join(errs...)
}

type setCloudStore interface {
	SetNodeCloudBinding(ctx context.Context, nodeID, provider, instanceID string) error
	GetNode(ctx context.Context, id string) (*core.NodeInfo, error)
	Close() error
}

var (
	setCloudPrimaryTimeout  = 5 * time.Second
	setCloudFallbackTimeout = 25 * time.Second
	setCloudStoreOpenFn     = func(ctx context.Context, target string) (setCloudStore, error) {
		return store.OpenTarget(ctx, target, 2)
	}
)

func isValidCloudProviderFlag(p string) bool {
	switch p {
	case "hetzner", "proxmox", "webhook":
		return true
	default:
		return false
	}
}

func warnStaticCloudBinding(st cli.Styler, cfg *config.Config, cfgPath, nodeID string) {
	if cfg == nil || len(cfg.Hub.NodeCloudBindings) == 0 {
		return
	}
	for k := range cfg.Hub.NodeCloudBindings {
		if strings.EqualFold(strings.TrimSpace(k), strings.TrimSpace(nodeID)) {
			st.Warn(os.Stdout, "note: %s still has a static hub.node_cloud_bindings.%s entry in %s; remove it from YAML to clear permanently", nodeID, k, cfgPath)
			return
		}
	}
}

func runNodesSetCloud(cfgPath string, args []string) error {
	const usage = "usage: vigil nodes set-cloud <node-id> --provider <hetzner|proxmox|webhook> --instance <id> (or --clear)"
	var nodeID, provider, instanceID string
	clearBinding := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil nodes set-cloud <node-id> --provider <hetzner|proxmox|webhook> --instance <id>")
			fmt.Fprintln(os.Stdout, "       vigil nodes set-cloud <node-id> --clear")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Bind or clear a Layer-4 cloud kill-switch target for a hub node.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --provider <name>           Cloud provider: hetzner, proxmox, or webhook")
			fmt.Fprintln(os.Stdout, "  --instance, --instance-id   Cloud server/VM/instance identifier")
			fmt.Fprintln(os.Stdout, "  --clear                     Remove any existing cloud kill-switch binding")
			return nil
		case a == "--provider" && i+1 < len(args):
			provider = strings.ToLower(strings.TrimSpace(args[i+1]))
			i++
		case strings.HasPrefix(a, "--provider="):
			provider = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--provider=")))
		case a == "--provider":
			return fmt.Errorf("--provider requires a value (hetzner, proxmox, or webhook)")
		case (a == "--instance" || a == "--instance-id") && i+1 < len(args):
			instanceID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--instance="):
			instanceID = strings.TrimSpace(strings.TrimPrefix(a, "--instance="))
		case strings.HasPrefix(a, "--instance-id="):
			instanceID = strings.TrimSpace(strings.TrimPrefix(a, "--instance-id="))
		case a == "--instance" || a == "--instance-id":
			return fmt.Errorf("%s requires a value", a)
		case a == "--clear":
			clearBinding = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q (%s)", a, usage)
		case nodeID == "":
			nodeID = strings.TrimSpace(a)
		default:
			return fmt.Errorf("unexpected argument %q (%s)", a, usage)
		}
	}
	if nodeID == "" {
		return fmt.Errorf("%s", usage)
	}
	if clearBinding {
		if provider != "" || instanceID != "" {
			return fmt.Errorf("--clear cannot be combined with --provider or --instance")
		}
	} else {
		if !isValidCloudProviderFlag(provider) {
			return fmt.Errorf("invalid --provider %q (expected hetzner, proxmox, or webhook)", provider)
		}
		if instanceID == "" {
			return fmt.Errorf("--instance is required when --provider is set (%s)", usage)
		}
		if err := config.ValidateCloudInstanceID(provider, instanceID); err != nil {
			return fmt.Errorf("invalid --instance: %w", err)
		}
	}

	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("nodes set-cloud must be run on the hub (current role=%s)", cfg.Role)
	}

	st.Header(os.Stdout, fmt.Sprintf("nodes set-cloud  %s", nodeID))

	baseURL, dialAddr, client := localWebAPIClient(cfg, setCloudPrimaryTimeout)
	endpoint := baseURL + "/api/nodes/" + url.PathEscape(nodeID) + "/cloud"
	payload, _ := json.Marshal(map[string]string{
		"provider":    provider,
		"instance_id": instanceID,
	})

	httpCtx, httpCancel := context.WithTimeout(context.Background(), setCloudPrimaryTimeout)

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		httpCancel()
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := resolveLocalWebToken(cfg); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	resp, reqErr := client.Do(req)
	if reqErr == nil {
		defer httpCancel()
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := strings.TrimSpace(string(body))
			if msg == "" {
				msg = resp.Status
			}
			return fmt.Errorf("POST %s returned %d: %s", endpoint, resp.StatusCode, msg)
		}
		if clearBinding {
			st.OK(os.Stdout, "node %s cloud binding cleared", nodeID)
			warnStaticCloudBinding(st, cfg, cfgPath, nodeID)
		} else {
			st.OK(os.Stdout, "node %s bound to cloud provider=%s instance=%s", nodeID, provider, instanceID)
		}
		return nil
	}
	httpCancel()

	// Hub daemon unreachable locally — fall back to updating the store directly with a fresh timeout.
	driverName := dbDriverDisplayName(cfg.EffectiveDBDriver())
	st.Info(os.Stdout, "hub daemon not reachable at %s; updating %s directly", dialAddr, driverName)
	fbCtx, fbCancel := context.WithTimeout(context.Background(), setCloudFallbackTimeout)
	defer fbCancel()

	dbStore, pErr := setCloudStoreOpenFn(fbCtx, cfg.EffectiveDBTarget())
	if pErr != nil {
		return fmt.Errorf("hub daemon unreachable (%v) and %s unavailable (%s): %w", reqErr, driverName, cfg.DisplayDBTarget(), pErr)
	}
	defer func() { _ = dbStore.Close() }()

	if err := dbStore.SetNodeCloudBinding(fbCtx, nodeID, provider, instanceID); err != nil {
		return fmt.Errorf("set cloud binding for node %s: %w", nodeID, err)
	}
	if clearBinding {
		st.OK(os.Stdout, "node %s cloud binding cleared in %s", nodeID, driverName)
		warnStaticCloudBinding(st, cfg, cfgPath, nodeID)
	} else {
		st.OK(os.Stdout, "node %s bound in %s to cloud provider=%s instance=%s", nodeID, driverName, provider, instanceID)
	}
	return nil
}

type unquarantineStore interface {
	GetNode(ctx context.Context, id string) (*core.NodeInfo, error)
	UpsertNode(ctx context.Context, node *core.NodeInfo) error
	ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error)
	GetIncidentByFingerprint(ctx context.Context, nodeID, fingerprint string) (*core.Incident, error)
	UpdateIncidentStatus(ctx context.Context, id, status string) error
	Close() error
}

var (
	unquarantinePrimaryTimeout  = 5 * time.Second
	unquarantineFallbackTimeout = 25 * time.Second
	unquarantineStoreOpenFn     = func(ctx context.Context, target string) (unquarantineStore, error) {
		return store.OpenTarget(ctx, target, 2)
	}
	cliTamperIncidentPrefixes = []string{
		"log_tampering:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
	}
)

func unquarantineNodeOffline(ctx context.Context, dbStore unquarantineStore, nodeID string) (*core.NodeInfo, int, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, 0, fmt.Errorf("node_id is required")
	}

	node, err := dbStore.GetNode(ctx, nodeID)
	if err != nil {
		return nil, 0, fmt.Errorf("load node %s: %w", nodeID, err)
	}

	resolved := 0
	if resolver, ok := dbStore.(core.FingerprintResolverStore); ok {
		for _, prefix := range cliTamperIncidentPrefixes {
			n, rErr := resolver.ResolveIncidentsByFingerprint(ctx, nodeID, prefix)
			if rErr != nil {
				return nil, resolved, fmt.Errorf("refusing to unquarantine node %s: resolve %s incidents failed: %w", nodeID, prefix, rErr)
			}
			resolved += int(n)
		}
	} else {
		seen := make(map[string]struct{})
		for _, status := range []string{core.IncidentStatusOpen, core.IncidentStatusResolving} {
			incs, lErr := dbStore.ListIncidents(ctx, core.IncidentFilter{
				NodeID: nodeID,
				Status: status,
			})
			if lErr != nil {
				return nil, resolved, fmt.Errorf("refusing to unquarantine node %s: list %s incidents failed: %w", nodeID, status, lErr)
			}
			for _, inc := range incs {
				if _, dup := seen[inc.ID]; dup {
					continue
				}
				for _, prefix := range cliTamperIncidentPrefixes {
					if strings.HasPrefix(inc.Fingerprint, prefix) {
						if uErr := dbStore.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved); uErr != nil {
							return nil, resolved, fmt.Errorf("refusing to unquarantine node %s: resolve incident %s: %w", nodeID, inc.ID, uErr)
						}
						seen[inc.ID] = struct{}{}
						resolved++
						break
					}
				}
			}
		}
	}

	// Also resolve any muted/ignored tamper incidents matching exact tamper fingerprints
	// so RePinNode / reconnect checks never see lingering non-resolved tamper records.
	for _, prefix := range cliTamperIncidentPrefixes {
		existing, gErr := dbStore.GetIncidentByFingerprint(ctx, nodeID, prefix+nodeID)
		if gErr != nil {
			if errors.Is(gErr, core.ErrNotFound) {
				continue
			}
			return nil, resolved, fmt.Errorf("refusing to unquarantine node %s: lookup tamper incident %s%s: %w", nodeID, prefix, nodeID, gErr)
		}
		if existing != nil && existing.Status != core.IncidentStatusResolved {
			if uErr := dbStore.UpdateIncidentStatus(ctx, existing.ID, core.IncidentStatusResolved); uErr != nil {
				return nil, resolved, fmt.Errorf("refusing to unquarantine node %s: resolve tamper incident %s: %w", nodeID, existing.ID, uErr)
			}
			resolved++
		}
	}

	node.Status = core.NodeStatusOffline
	node.UpdatedAt = time.Now().UTC()
	if err := dbStore.UpsertNode(ctx, node); err != nil {
		return nil, resolved, fmt.Errorf("update node %s: %w", nodeID, err)
	}
	return node, resolved, nil
}

func postSingleNodeUnquarantine(baseURL string, client *http.Client, token, nodeID string, timeout time.Duration) (string, int, string, error) {
	endpoint := baseURL + "/api/nodes/" + url.PathEscape(nodeID) + "/unquarantine"

	httpCtx, httpCancel := context.WithTimeout(context.Background(), timeout)
	defer httpCancel()

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, endpoint, bytes.NewReader([]byte("{}")))
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		msg = resp.Status
	}
	var result struct {
		OK     bool   `json:"ok"`
		NodeID string `json:"node_id"`
		Status string `json:"status"`
	}
	_ = json.Unmarshal(body, &result)
	status := strings.TrimSpace(result.Status)
	if status == "" {
		status = core.NodeStatusOffline
	}
	return status, resp.StatusCode, msg, nil
}

func runNodesUnquarantine(cfgPath string, args []string) error {
	const usage = "usage: vigil nodes unquarantine <node-id>"
	var nodeID string
	for _, a := range args {
		trimmed := strings.TrimSpace(a)
		switch {
		case isHelpFlag(trimmed):
			fmt.Fprintln(os.Stdout, "Usage: vigil nodes unquarantine <node-id>")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Clear tamper quarantine (status=tampered -> offline) for <node-id> and resolve active tamper incidents.")
			return nil
		case strings.HasPrefix(trimmed, "-"):
			return fmt.Errorf("unknown flag %q (%s)", a, usage)
		case nodeID == "":
			nodeID = trimmed
		default:
			return fmt.Errorf("unexpected argument %q (%s)", a, usage)
		}
	}
	if nodeID == "" {
		return fmt.Errorf("%s", usage)
	}

	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("nodes unquarantine must be run on the hub (current role=%s)", cfg.Role)
	}

	st.Header(os.Stdout, fmt.Sprintf("nodes unquarantine  %s", cli.CleanTerm(nodeID)))
	baseURL, dialAddr, client := localWebAPIClient(cfg, unquarantinePrimaryTimeout)
	webTok := resolveLocalWebToken(cfg)

	status, httpStatus, bodyText, reqErr := postSingleNodeUnquarantine(baseURL, client, webTok, nodeID, unquarantinePrimaryTimeout)
	if reqErr == nil {
		if httpStatus < 200 || httpStatus >= 300 {
			return fmt.Errorf("POST %s/api/nodes/%s/unquarantine returned %d: %s", baseURL, url.PathEscape(nodeID), httpStatus, bodyText)
		}
		st.OK(os.Stdout, "node %s unquarantined (status=%s)", cli.CleanTerm(nodeID), cli.CleanTerm(status))
		return nil
	}

	// Hub daemon unreachable locally — fall back to updating the store directly with a fresh timeout.
	driverName := dbDriverDisplayName(cfg.EffectiveDBDriver())
	st.Info(os.Stdout, "hub daemon not reachable at %s; updating %s directly", dialAddr, driverName)
	fbCtx, fbCancel := context.WithTimeout(context.Background(), unquarantineFallbackTimeout)
	defer fbCancel()

	dbStore, pErr := unquarantineStoreOpenFn(fbCtx, cfg.EffectiveDBTarget())
	if pErr != nil {
		return fmt.Errorf("hub daemon unreachable (%v) and %s unavailable (%s): %w", reqErr, driverName, cfg.DisplayDBTarget(), pErr)
	}
	defer func() { _ = dbStore.Close() }()

	updated, resolved, err := unquarantineNodeOffline(fbCtx, dbStore, nodeID)
	if err != nil {
		return err
	}
	st.OK(os.Stdout, "node %s unquarantined in %s (status=%s, resolved %d tamper incident(s))",
		cli.CleanTerm(nodeID), driverName, cli.CleanTerm(updated.Status), resolved)
	return nil
}
