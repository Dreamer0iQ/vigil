package collector

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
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

// Collect gathers systemd units and Docker containers and emits signals for failed/unhealthy
// units unless suppressed by Deploy Quiet Mode.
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

	phase := c.Phase()
	if phase != core.DeployNormal {
		return nil, nil
	}

	var signals []core.Signal
	for _, s := range services {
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
		hostRootMounted := strings.Contains(s.SubState, "[host_mount=")
		if s.Kind == core.ServiceKindDocker && s.Active && (s.Privileged || s.DockerSockMounted || hostRootMounted) {
			detail := "privileged container"
			if s.DockerSockMounted {
				detail = "docker.sock mounted inside container"
			} else if hostRootMounted {
				detail = "host root filesystem mounted inside container"
			}
			signals = append(signals, core.Signal{
				Source:      "services",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("docker_risk:%s:%s", c.nodeID, s.Name),
				Title:       fmt.Sprintf("Docker container %s: %s", s.Name, detail),
				Severity:    core.SeverityHigh,
				RawData: map[string]any{
					"name":                s.Name,
					"privileged":          s.Privileged,
					"docker_sock_mounted": s.DockerSockMounted,
					"host_root_mounted":   hostRootMounted,
				},
				TS: now,
			})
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
	out, _ := exec.CommandContext(checkCtx, "systemctl", "is-enabled", "--", unit).Output() // #nosec G204 -- unit validated by isValidUnitArg
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return strings.TrimSpace(line)
}

func defaultListSystemd(ctx context.Context) ([]core.ServiceStatus, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var res []core.ServiceStatus
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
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

func defaultListDocker(ctx context.Context) ([]core.ServiceStatus, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "docker", "ps", "-a", "--format", "{{json .}}")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var res []core.ServiceStatus
	var ids []string
	idxByID := make(map[string]int)
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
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
		active := row.State == "running"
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
		if row.ID != "" && !strings.HasPrefix(row.ID, "-") && len(ids) < 50 {
			ids = append(ids, row.ID)
			idxByID[row.ID] = idx
		}
	}

	// Follow up with bounded docker inspect for accurate Privileged, Mounts (/, /root, docker.sock), and Created age.
	if len(ids) > 0 {
		inspectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		args := append([]string{"inspect"}, ids...)
		if inspOut, err := exec.CommandContext(inspectCtx, "docker", args...).Output(); err == nil {
			var inspected []struct {
				ID         string `json:"Id"`
				Name       string `json:"Name"`
				Created    string `json:"Created"`
				HostConfig struct {
					Privileged bool `json:"Privileged"`
				} `json:"HostConfig"`
				Mounts []struct {
					Source string `json:"Source"`
				} `json:"Mounts"`
			}
			if json.Unmarshal(inspOut, &inspected) == nil {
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
					for _, m := range item.Mounts {
						src := strings.TrimSpace(m.Source)
						if strings.Contains(src, "docker.sock") {
							res[idx].DockerSockMounted = true
						}
						if src == "/" || src == "/root" || strings.HasPrefix(src, "/root/") {
							// Mark risky host root mount in SubState so signal/UI surfaces it distinctly from docker.sock.
							tag := fmt.Sprintf("host_mount=%s", src)
							if !strings.Contains(res[idx].SubState, tag) {
								res[idx].SubState = strings.TrimSpace(res[idx].SubState + " [" + tag + "]")
							}
						}
					}
					if item.Created != "" {
						if t, terr := time.Parse(time.RFC3339Nano, item.Created); terr == nil {
							ageDays := int(now.Sub(t).Hours() / 24)
							if ageDays >= 180 {
								tag := fmt.Sprintf("stale_age=%dd", ageDays)
								if !strings.Contains(res[idx].SubState, tag) {
									res[idx].SubState = strings.TrimSpace(res[idx].SubState + " [" + tag + "]")
								}
							}
						}
					}
				}
			}
		}
	}

	return res, nil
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
	out, err := exec.CommandContext(ctx, "cscli", "decisions", "list", "-o", "json").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("cscli decisions list: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
