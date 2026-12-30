package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/execsafe"
)

const (
	svcCommandTimeout    = 5 * time.Second
	svcScannerMaxBytes   = 1024 * 1024 // 1 MiB
	svcDefaultMaxInspect = 200
	svcMaxRunningInspect = 200
)

// ServicesCollector monitors systemd units, Docker containers, Deploy Quiet Mode,
// and optional CrowdSec presence/ban list.
type ServicesCollector struct {
	mu               sync.RWMutex
	nodeID           string
	interval         time.Duration
	latest           []core.ServiceStatus
	deployUntil      time.Time
	settlingUntil    time.Time
	deployReason     string
	settlingDuration time.Duration
	nowFn            func() time.Time
	listSystemdFn    func(ctx context.Context) ([]core.ServiceStatus, error)
	listDockerFn     func(ctx context.Context) ([]core.ServiceStatus, error)
	unitFileStateFn  func(ctx context.Context, unit string) string
	prevDockerStates map[string]string
}

var _ core.Collector = (*ServicesCollector)(nil)

// benignOneshotSystemdUnits lists harmless boot-wait and periodic timer oneshot units
// that frequently show failed state on cloud VPSes without indicating a service outage.
var benignOneshotSystemdUnits = map[string]struct{}{
	"systemd-networkd-wait-online.service": {},
	"man-db.service":                       {},
	"apt-daily.service":                    {},
	"apt-daily-upgrade.service":            {},
}

func isBenignOneshotSystemdUnit(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if _, ok := benignOneshotSystemdUnits[lower]; ok {
		return true
	}
	if !strings.HasSuffix(lower, ".service") {
		if _, ok := benignOneshotSystemdUnits[lower+".service"]; ok {
			return true
		}
	}
	return false
}

func isDisabledUnitFileState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "disabled", "disabled-runtime", "masked", "masked-runtime":
		return true
	default:
		return false
	}
}

// NewServicesCollector creates a ServicesCollector with a 3-minute default settling window.
func NewServicesCollector(nodeID string, interval time.Duration) *ServicesCollector {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &ServicesCollector{
		nodeID:           nodeID,
		interval:         interval,
		settlingDuration: 3 * time.Minute,
		nowFn:            time.Now,
		listSystemdFn:    defaultListSystemd,
		listDockerFn:     defaultListDocker,
		unitFileStateFn:  defaultSystemdUnitFileState,
		prevDockerStates: make(map[string]string),
	}
}

// SetNowFunc overrides clock (for tests).
func (c *ServicesCollector) SetNowFunc(fn func() time.Time) {
	c.mu.Lock()
	c.nowFn = fn
	c.mu.Unlock()
}

// SetListSystemdFunc overrides systemd unit listing (for tests). Passing nil
// restores the default systemctl-backed lister.
func (c *ServicesCollector) SetListSystemdFunc(fn func(ctx context.Context) ([]core.ServiceStatus, error)) {
	c.mu.Lock()
	if fn == nil {
		c.listSystemdFn = defaultListSystemd
	} else {
		c.listSystemdFn = fn
	}
	c.mu.Unlock()
}

// SetDeployWindow activates Deploy Quiet Mode: NORMAL -> DEPLOYING -> SETTLING -> NORMAL.
func (c *ServicesCollector) SetDeployWindow(dur time.Duration, reason string) {
	if dur <= 0 {
		dur = 10 * time.Minute
	}
	c.mu.Lock()
	now := c.nowFn().UTC()
	c.deployUntil = now.Add(dur)
	c.settlingUntil = c.deployUntil.Add(c.settlingDuration)
	c.deployReason = reason
	c.mu.Unlock()
}

// ClearDeployWindow ends Deploy Quiet Mode immediately.
func (c *ServicesCollector) ClearDeployWindow() {
	c.mu.Lock()
	c.deployUntil = time.Time{}
	c.settlingUntil = time.Time{}
	c.deployReason = ""
	c.mu.Unlock()
}

// Phase returns the current Deploy Quiet Mode phase.
func (c *ServicesCollector) Phase() core.DeployPhase {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := c.nowFn().UTC()
	if !c.deployUntil.IsZero() && now.Before(c.deployUntil) {
		return core.DeployDeploying
	}
	if !c.settlingUntil.IsZero() && now.Before(c.settlingUntil) {
		return core.DeploySettling
	}
	return core.DeployNormal
}

// Name returns the collector identifier.
func (c *ServicesCollector) Name() string { return "services" }

// Interval returns the polling interval.
func (c *ServicesCollector) Interval() time.Duration { return c.interval }

// LatestServices returns the last collected systemd + Docker statuses.
func (c *ServicesCollector) LatestServices() []core.ServiceStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]core.ServiceStatus, len(c.latest))
	copy(out, c.latest)
	return out
}

func isNonZeroDockerExit(subState string) bool {
	lower := strings.ToLower(subState)
	idx := strings.Index(lower, "exited (")
	if idx < 0 {
		return false
	}
	rest := lower[idx+len("exited ("):]
	end := strings.IndexByte(rest, ')')
	if end <= 0 {
		return false
	}
	code := strings.TrimSpace(rest[:end])
	return code != "" && code != "0"
}

func svcExtractSubStateTags(subState, key string) []string {
	prefix := "[" + key + "="
	var out []string
	rem := subState
	for {
		idx := strings.Index(rem, prefix)
		if idx < 0 {
			break
		}
		rem = rem[idx+len(prefix):]
		end := strings.IndexByte(rem, ']')
		if end < 0 {
			break
		}
		if val := strings.TrimSpace(rem[:end]); val != "" {
			out = append(out, val)
		}
		rem = rem[end+1:]
	}
	return out
}

func svcAppendSubStateTag(subState, tag string) string {
	bracketed := "[" + tag + "]"
	if strings.Contains(subState, bracketed) {
		return subState
	}
	return strings.TrimSpace(subState + " " + bracketed)
}

func svcIsHostRootMount(src string) bool {
	return src == "/" || pathWithinDir(src, "/root")
}

func svcIsBenignEtcMount(cleaned string) bool {
	switch cleaned {
	case "/etc/localtime", "/etc/timezone":
		return true
	default:
		return false
	}
}

func svcIsSensitiveHostMount(src string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(src))
	if cleaned == "" || cleaned == "." {
		return false
	}
	if svcIsBenignEtcMount(cleaned) {
		return false
	}
	lower := strings.ToLower(cleaned)
	if strings.Contains(lower, "containerd.sock") || strings.Contains(lower, "podman.sock") {
		return true
	}
	if svcIsHostRootMount(cleaned) {
		return true
	}
	for _, dir := range []string{"/var/run", "/run", "/etc", "/dev", "/proc"} {
		if pathWithinDir(cleaned, dir) {
			return true
		}
	}
	return false
}

func svcIsDangerousCap(capName string) (string, bool) {
	norm := strings.ToUpper(strings.TrimSpace(capName))
	norm = strings.TrimPrefix(norm, "CAP_")
	switch norm {
	case "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "ALL", "SYS_RAWIO", "NET_ADMIN", "BPF":
		return norm, true
	default:
		return "", false
	}
}

func svcExtractDockerRisks(s core.ServiceStatus) (risks []string, hostRootMounted bool) {
	if s.DockerSockMounted {
		risks = append(risks, "docker.sock mounted inside container")
	}
	if s.Privileged {
		risks = append(risks, "privileged container")
	}
	for _, mnt := range svcExtractSubStateTags(s.SubState, "host_mount") {
		if svcIsHostRootMount(mnt) {
			hostRootMounted = true
			risks = append(risks, fmt.Sprintf("host root filesystem mounted inside container (%s)", mnt))
		} else {
			risks = append(risks, fmt.Sprintf("sensitive host path mounted (%s)", mnt))
		}
	}
	for _, caps := range svcExtractSubStateTags(s.SubState, "cap_add") {
		risks = append(risks, fmt.Sprintf("dangerous capabilities added (%s)", caps))
	}
	for _, ns := range svcExtractSubStateTags(s.SubState, "host_ns") {
		risks = append(risks, fmt.Sprintf("host namespace shared (%s)", ns))
	}
	for _, opt := range svcExtractSubStateTags(s.SubState, "sec_opt") {
		risks = append(risks, fmt.Sprintf("security confinement disabled (%s)", opt))
	}
	for _, devs := range svcExtractSubStateTags(s.SubState, "devices") {
		risks = append(risks, fmt.Sprintf("host devices exposed (%s)", devs))
	}
	return risks, hostRootMounted
}

// Collect gathers systemd units and Docker containers and emits signals for failed/unhealthy
// units (suppressed during Deploy Quiet Mode) and Docker container security risks
// (NEVER suppressed during Deploy Quiet Mode).
func (c *ServicesCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	c.mu.RLock()
	sysdFn := c.listSystemdFn
	dockFn := c.listDockerFn
	unitStateFn := c.unitFileStateFn
	now := c.nowFn().UTC()
	c.mu.RUnlock()

	var services []core.ServiceStatus
	if sysdFn != nil {
		if svcs, err := sysdFn(ctx); err == nil {
			services = append(services, svcs...)
		}
	}
	if dockFn != nil {
		if ctrs, err := dockFn(ctx); err == nil {
			services = append(services, ctrs...)
		}
	}

	c.mu.Lock()
	prevStates := make(map[string]string, len(c.prevDockerStates))
	for k, v := range c.prevDockerStates {
		prevStates[k] = v
	}
	nextStates := make(map[string]string)
	for _, s := range services {
		if s.Kind == core.ServiceKindDocker {
			nextStates[s.Name] = strings.ToLower(s.State)
		}
	}
	c.prevDockerStates = nextStates
	c.latest = services
	c.mu.Unlock()

	inDeployQuiet := c.Phase() != core.DeployNormal

	var signals []core.Signal
	for _, s := range services {
		if !inDeployQuiet {
			stLower := strings.ToLower(s.State)
			isDown := s.State == "failed"
			if isDown && s.Kind == core.ServiceKindSystemd {
				if isBenignOneshotSystemdUnit(s.Name) {
					isDown = false
				} else if unitStateFn != nil && isDisabledUnitFileState(unitStateFn(ctx, s.Name)) {
					isDown = false
				}
			}
			if s.Kind == core.ServiceKindDocker {
				if stLower == "restarting" || stLower == "dead" || (!s.Healthy && s.Active) {
					isDown = true
				} else if stLower == "exited" && isNonZeroDockerExit(s.SubState) {
					prev := prevStates[s.Name]
					if prev == "running" || prev == "restarting" {
						isDown = true
					}
				}
			}
			if isDown {
				signals = append(signals, core.Signal{
					Source:      "services",
					NodeID:      c.nodeID,
					Fingerprint: fmt.Sprintf("service_down:%s:%s:%s", c.nodeID, s.Kind, s.Name),
					Title:       fmt.Sprintf("%s %s is %s (%s)", s.Kind, s.Name, s.State, s.SubState),
					Severity:    core.SeverityHigh,
					RawData: map[string]any{
						"name":                s.Name,
						"kind":                s.Kind,
						"state":               s.State,
						"sub_state":           s.SubState,
						"privileged":          s.Privileged,
						"docker_sock_mounted": s.DockerSockMounted,
					},
					TS: now,
				})
			}
		}

		// Security signals for risky active or restarting containers are NEVER suppressed during Deploy Quiet Mode.
		if s.Kind == core.ServiceKindDocker && (s.Active || strings.ToLower(strings.TrimSpace(s.State)) == "restarting") {
			risks, hostRootMounted := svcExtractDockerRisks(s)
			if len(risks) > 0 {
				signals = append(signals, core.Signal{
					Source:      "services",
					NodeID:      c.nodeID,
					Fingerprint: fmt.Sprintf("docker_risk:%s:%s", c.nodeID, s.Name),
					Title:       fmt.Sprintf("Docker container %s: %s", s.Name, strings.Join(risks, "; ")),
					Severity:    core.SeverityHigh,
					RawData: map[string]any{
						"name":                s.Name,
						"privileged":          s.Privileged,
						"docker_sock_mounted": s.DockerSockMounted,
						"host_root_mounted":   hostRootMounted,
						"risks":               risks,
						"sub_state":           s.SubState,
					},
					TS: now,
				})
			}
		}
	}
	return signals, nil
}

func isValidUnitArg(unit string) bool {
	if unit == "" || strings.HasPrefix(unit, "-") || len(unit) > 256 {
		return false
	}
	for i := 0; i < len(unit); i++ {
		ch := unit[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '@' || ch == '_' ||
			ch == '.' || ch == ':' || ch == '-'
		if !ok {
			return false
		}
	}
	return true
}

func defaultSystemdUnitFileState(ctx context.Context, unit string) string {
	unit = strings.TrimSpace(unit)
	if !isValidUnitArg(unit) {
		return ""
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return ""
	}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// systemctl is-enabled returns exit code 1 for disabled/masked/static units while
	// still writing the unit file state to stdout, so inspect output regardless of err.
	cmd, err := execsafe.CommandContext(checkCtx, []string{"systemctl"}, "systemctl", execsafe.WithEndOfOptions([]string{"is-enabled"}, unit)...) // #nosec G204 -- unit validated by isValidUnitArg
	if err != nil {
		return ""
	}
	out, _ := cmd.Output()
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(line)
}

func defaultListSystemd(ctx context.Context) ([]core.ServiceStatus, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil, err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, svcCommandTimeout)
	defer cancel()
	cmd, err := execsafe.CommandContext(cmdCtx, []string{"systemctl"}, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain")
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var res []core.ServiceStatus
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	scanner.Buffer(make([]byte, 0, 64*1024), svcScannerMaxBytes)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		name, _, activeState, subState := fields[0], fields[1], fields[2], fields[3]
		res = append(res, core.ServiceStatus{
			Name:      name,
			Kind:      core.ServiceKindSystemd,
			State:     activeState,
			SubState:  subState,
			Active:    activeState == "active",
			Healthy:   activeState == "active" || activeState == "inactive",
			UpdatedAt: now,
		})
	}
	return res, nil
}

func svcParseDockerPSAndSelectInspectIDs(psOut []byte, now time.Time, maxInspect int) ([]core.ServiceStatus, []string, map[string]int) {
	if maxInspect <= 0 {
		maxInspect = svcDefaultMaxInspect
	}
	var res []core.ServiceStatus
	var runningIDs []string
	var stoppedIDs []string
	idxByID := make(map[string]int)

	scanner := bufio.NewScanner(bytes.NewReader(psOut))
	scanner.Buffer(make([]byte, 0, 64*1024), svcScannerMaxBytes)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row struct {
			ID     string `json:"ID"`
			Names  string `json:"Names"`
			Image  string `json:"Image"`
			State  string `json:"State"`
			Status string `json:"Status"`
			Mounts string `json:"Mounts"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		name := row.Names
		sockMounted := strings.Contains(row.Mounts, "docker.sock")
		stLower := strings.ToLower(strings.TrimSpace(row.State))
		active := stLower == "running"
		healthy := active && !strings.Contains(strings.ToLower(row.Status), "unhealthy")
		idx := len(res)
		res = append(res, core.ServiceStatus{
			Name:              name,
			Kind:              core.ServiceKindDocker,
			State:             row.State,
			SubState:          row.Status,
			Active:            active,
			Healthy:           healthy,
			Image:             row.Image,
			DockerSockMounted: sockMounted,
			UpdatedAt:         now,
		})
		if row.ID != "" && !strings.HasPrefix(row.ID, "-") {
			idxByID[row.ID] = idx
			if active || stLower == "restarting" {
				runningIDs = append(runningIDs, row.ID)
			} else {
				stoppedIDs = append(stoppedIDs, row.ID)
			}
		}
	}

	// Prioritize ALL running/restarting containers ahead of stopped containers so stopped
	// container churn can never evict live containers from docker inspect security checks.
	var ids []string
	if len(runningIDs) > svcMaxRunningInspect {
		runningIDs = runningIDs[:svcMaxRunningInspect]
	}
	ids = append(ids, runningIDs...)
	for _, id := range stoppedIDs {
		if len(ids) >= maxInspect {
			break
		}
		ids = append(ids, id)
	}
	return res, ids, idxByID
}

func svcApplyDockerInspect(res []core.ServiceStatus, idxByID map[string]int, inspOut []byte) {
	trimmed := bytes.TrimSpace(inspOut)
	if len(trimmed) == 0 {
		return
	}
	var inspected []struct {
		ID         string `json:"Id"`
		Name       string `json:"Name"`
		HostConfig struct {
			Privileged  bool     `json:"Privileged"`
			CapAdd      []string `json:"CapAdd"`
			PidMode     string   `json:"PidMode"`
			NetworkMode string   `json:"NetworkMode"`
			IpcMode     string   `json:"IpcMode"`
			UsernsMode  string   `json:"UsernsMode"`
			SecurityOpt []string `json:"SecurityOpt"`
			Devices     []struct {
				PathOnHost        string `json:"PathOnHost"`
				PathInContainer   string `json:"PathInContainer"`
				CgroupPermissions string `json:"CgroupPermissions"`
			} `json:"Devices"`
		} `json:"HostConfig"`
		Mounts []struct {
			Type   string `json:"Type"`
			Source string `json:"Source"`
		} `json:"Mounts"`
	}
	if err := json.Unmarshal(trimmed, &inspected); err != nil {
		return
	}

	for _, item := range inspected {
		idx := -1
		for shortID, i := range idxByID {
			if strings.HasPrefix(item.ID, shortID) {
				idx = i
				break
			}
		}
		if idx < 0 {
			continue
		}
		if item.HostConfig.Privileged {
			res[idx].Privileged = true
		}

		var badCaps []string
		seenCap := make(map[string]struct{})
		for _, rawCap := range item.HostConfig.CapAdd {
			if norm, risky := svcIsDangerousCap(rawCap); risky {
				if _, dup := seenCap[norm]; !dup {
					seenCap[norm] = struct{}{}
					badCaps = append(badCaps, norm)
				}
			}
		}
		if len(badCaps) > 0 {
			res[idx].SubState = svcAppendSubStateTag(res[idx].SubState, "cap_add="+strings.Join(badCaps, ","))
		}

		var hostNS []string
		if strings.EqualFold(strings.TrimSpace(item.HostConfig.PidMode), "host") {
			hostNS = append(hostNS, "pid")
		}
		if strings.EqualFold(strings.TrimSpace(item.HostConfig.NetworkMode), "host") {
			hostNS = append(hostNS, "network")
		}
		if strings.EqualFold(strings.TrimSpace(item.HostConfig.IpcMode), "host") {
			hostNS = append(hostNS, "ipc")
		}
		if strings.EqualFold(strings.TrimSpace(item.HostConfig.UsernsMode), "host") {
			hostNS = append(hostNS, "userns")
		}
		if len(hostNS) > 0 {
			res[idx].SubState = svcAppendSubStateTag(res[idx].SubState, "host_ns="+strings.Join(hostNS, ","))
		}

		var badSecOpts []string
		seenSecOpt := make(map[string]struct{})
		addSecOpt := func(tag string) {
			if _, dup := seenSecOpt[tag]; !dup {
				seenSecOpt[tag] = struct{}{}
				badSecOpts = append(badSecOpts, tag)
			}
		}
		for _, opt := range item.HostConfig.SecurityOpt {
			lowerOpt := strings.ToLower(strings.TrimSpace(opt))
			if strings.Contains(lowerOpt, "seccomp=unconfined") || strings.Contains(lowerOpt, "seccomp:unconfined") {
				addSecOpt("seccomp=unconfined")
			}
			if strings.Contains(lowerOpt, "apparmor=unconfined") || strings.Contains(lowerOpt, "apparmor:unconfined") {
				addSecOpt("apparmor=unconfined")
			}
			if strings.Contains(lowerOpt, "label=disable") || strings.Contains(lowerOpt, "label:disable") {
				addSecOpt("label=disable")
			}
		}
		if len(badSecOpts) > 0 {
			res[idx].SubState = svcAppendSubStateTag(res[idx].SubState, "sec_opt="+strings.Join(badSecOpts, ","))
		}

		var devPaths []string
		for _, dev := range item.HostConfig.Devices {
			p := strings.TrimSpace(dev.PathOnHost)
			if p != "" && len(devPaths) < 5 {
				devPaths = append(devPaths, p)
			}
		}
		if len(devPaths) > 0 {
			res[idx].SubState = svcAppendSubStateTag(res[idx].SubState, "devices="+strings.Join(devPaths, ","))
		}

		for _, m := range item.Mounts {
			if strings.EqualFold(strings.TrimSpace(m.Type), "tmpfs") {
				continue
			}
			src := strings.TrimSpace(m.Source)
			if src == "" {
				continue
			}
			if strings.Contains(strings.ToLower(src), "docker.sock") {
				res[idx].DockerSockMounted = true
			}
			if svcIsSensitiveHostMount(src) {
				cleaned := filepath.Clean(src)
				res[idx].SubState = svcAppendSubStateTag(res[idx].SubState, fmt.Sprintf("host_mount=%s", cleaned))
			}
		}
	}
}

func svcListDockerWithRunner(ctx context.Context, runCmd func(ctx context.Context, args ...string) ([]byte, error)) ([]core.ServiceStatus, error) {
	psCtx, psCancel := context.WithTimeout(ctx, svcCommandTimeout)
	defer psCancel()
	out, err := runCmd(psCtx, "ps", "-a", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	res, ids, idxByID := svcParseDockerPSAndSelectInspectIDs(out, now, svcDefaultMaxInspect)

	// Follow up with bounded docker inspect for Privileged, CapAdd, host namespaces,
	// SecurityOpt, Devices, and sensitive mounts.
	// Parse stdout JSON even when docker inspect exits non-zero (e.g. a --rm container vanished mid-inspect).
	if len(ids) > 0 {
		inspectCtx, cancel := context.WithTimeout(ctx, svcCommandTimeout)
		defer cancel()
		args := append([]string{"inspect"}, ids...)
		inspOut, _ := runCmd(inspectCtx, args...)
		if len(bytes.TrimSpace(inspOut)) > 0 {
			svcApplyDockerInspect(res, idxByID, inspOut)
		}
	}

	return res, nil
}

func defaultListDocker(ctx context.Context) ([]core.ServiceStatus, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, err
	}
	return svcListDockerWithRunner(ctx, func(cmdCtx context.Context, args ...string) ([]byte, error) {
		cmd, err := execsafe.CommandContext(cmdCtx, []string{"docker"}, "docker", args...)
		if err != nil {
			return nil, err
		}
		return cmd.Output()
	})
}

// CrowdSecAvailable reports whether `cscli` is installed.
func CrowdSecAvailable() bool {
	_, err := exec.LookPath("cscli")
	return err == nil
}

// ListCrowdSecBans returns active CrowdSec decisions JSON if cscli is installed.
func ListCrowdSecBans(ctx context.Context) (string, error) {
	if !CrowdSecAvailable() {
		return "", fmt.Errorf("cscli not installed")
	}
	csCtx, cancel := context.WithTimeout(ctx, svcCommandTimeout)
	defer cancel()
	out, err := execsafe.Run(csCtx, []string{"cscli"}, "cscli", "decisions", "list", "-o", "json")
	if err != nil {
		return "", fmt.Errorf("cscli decisions list: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
