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
}

var _ core.Collector = (*ServicesCollector)(nil)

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

// Collect gathers systemd units and Docker containers and emits signals for failed/unhealthy
// units unless suppressed by Deploy Quiet Mode.
func (c *ServicesCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	c.mu.RLock()
	sysdFn := c.listSystemdFn
	dockFn := c.listDockerFn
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
	c.latest = services
	c.mu.Unlock()

	phase := c.Phase()
	if phase != core.DeployNormal {
		return nil, nil
	}

	var signals []core.Signal
	for _, s := range services {
		if s.State == "failed" || (!s.Healthy && s.Active && s.Kind == core.ServiceKindDocker) {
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
		if s.Kind == core.ServiceKindDocker && (s.Privileged || s.DockerSockMounted) {
			detail := "privileged container"
			if s.DockerSockMounted {
				detail = "docker.sock mounted inside container"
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
				},
				TS: now,
			})
		}
	}
	return signals, nil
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
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row struct {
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
