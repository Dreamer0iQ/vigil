package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

const (
	defaultAPITimeout  = 30 * time.Second
	longAPITimeout     = 180 * time.Second
	maxAPIResponseSize = 16 << 20 // 16 MiB
	maxSSELineBytes    = 1 << 20  // 1 MiB max single SSE line
	maxSSEEventBytes   = 2 << 20  // 2 MiB max buffered SSE event
)

var (
	// ErrUnauthorized is returned when the Hub API rejects the bearer token with HTTP 401.
	ErrUnauthorized = errors.New("hub API unauthorized")
	// ErrStreamOverflow is returned when the SSE stream exceeds maximum line or event buffer caps.
	ErrStreamOverflow = errors.New("hub SSE stream exceeded maximum line or event size")
)

// APIError represents a non-2xx HTTP response returned by the remote Hub API.
type APIError struct {
	StatusCode int
	Endpoint   string
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("hub API %s returned HTTP %d: %s", e.Endpoint, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("hub API %s returned HTTP %d", e.Endpoint, e.StatusCode)
}

func (e *APIError) Unwrap() error {
	if e.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if e.StatusCode == http.StatusNotFound {
		return core.ErrNotFound
	}
	return nil
}

// Overview mirrors the JSON payload returned by GET /api/overview.
type Overview struct {
	NodeName          string               `json:"node_name"`
	Role              core.Role            `json:"role"`
	Status            core.SurvivalStatus  `json:"status"`
	DeployPhase       core.DeployPhase     `json:"deploy_phase"`
	WorkUntil         string               `json:"work_until,omitempty"`
	Survival          core.SurvivalMetrics `json:"survival"`
	ExposedPorts      int                  `json:"exposed_ports"`
	OpenProxyCount    int                  `json:"open_proxy_count"`
	SSRFCount         int                  `json:"ssrf_count"`
	ActiveIncidents   int                  `json:"active_incidents"`
	CriticalIncidents int                  `json:"critical_incidents"`
	OpenVulns         int                  `json:"open_vulns"`
	KEVVulns          int                  `json:"kev_vulns"`
	ActionableVulns   int                  `json:"actionable_vulns"`
	NodeCount         int                  `json:"node_count"`
	OnlineNodes       int                  `json:"online_nodes"`
	DailySpendUSD     float64              `json:"daily_spend_usd"`
	DailyBudgetUSD    float64              `json:"daily_budget_usd"`
	CacheHitPct       float64              `json:"cache_hit_pct"`
	Paused            bool                 `json:"paused"`
	AutonomousMode    bool                 `json:"autonomous_mode"`
	LLMProvider       string               `json:"llm_provider,omitempty"`
	LLMModel          string               `json:"llm_model,omitempty"`
	AIMode            string               `json:"ai_mode,omitempty"`
	Theme             string               `json:"theme,omitempty"`
	Version           string               `json:"version,omitempty"`
	LatestVersion     string               `json:"latest_version,omitempty"`
	UpdateAvailable   bool                 `json:"update_available,omitempty"`
	Timestamp         string               `json:"timestamp,omitempty"`
}

// NodeOverview mirrors an entry returned by GET /api/nodes.
type NodeOverview struct {
	core.NodeInfo
}

// IncidentDetail mirrors the JSON payload returned by GET /api/incidents/{id}.
type IncidentDetail struct {
	Incident   core.Incident       `json:"incident"`
	AgentSteps []core.AgentStep    `json:"agent_steps"`
	Evidence   []core.EvidenceItem `json:"evidence,omitempty"`
}

// ActionResponse summarizes the result of a mutating Hub API action such as ResolveIncident.
type ActionResponse struct {
	OK       bool           `json:"ok,omitempty"`
	ID       string         `json:"id,omitempty"`
	Status   string         `json:"status,omitempty"`
	Message  string         `json:"message,omitempty"`
	Incident *core.Incident `json:"incident,omitempty"`
}

// CronListResponse mirrors the JSON payload returned by GET /api/cron.
type CronListResponse struct {
	CronJobs   []core.CronJob `json:"cron_jobs"`
	Total      int            `json:"total"`
	Suspicious int            `json:"suspicious"`
}

// StreamEvent represents a single Server-Sent Event received from GET /api/stream.
type StreamEvent struct {
	Event      string          `json:"event"`
	Type       string          `json:"type,omitempty"`
	NodeID     string          `json:"node_id,omitempty"`
	IncidentID string          `json:"incident_id,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	TS         time.Time       `json:"ts,omitempty"`
	RawData    string          `json:"raw_data,omitempty"`
}

// Client is a typed HTTP + SSE client for a remote vigil Hub tunneled over SSH.
type Client struct {
	profile   RemoteProfile
	baseURL   string
	tunnel    *SSHTunnel
	ownsTun   bool
	transport *http.Transport
	httpCli   *http.Client
	sseCli    *http.Client

	tokenMu   sync.RWMutex
	token     string
	refreshMu sync.Mutex
}

// NewClient opens a strict key-only SSHTunnel to profile, dynamically fetches the Hub
// access token in RAM when TokenMode == "dynamic", and returns a ready Hub API client.
func NewClient(ctx context.Context, profile RemoteProfile, opts DialOptions) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rawURLSet := strings.TrimSpace(profile.RemoteURL) != ""
	p := profile.WithDefaults()
	if p.SSHHost == "" {
		return nil, errors.New("remote profile ssh_host is required")
	}

	tunnel := NewSSHTunnel(p, opts)
	if err := tunnel.Connect(ctx); err != nil {
		return nil, err
	}
	if p.HostKeyFP == "" {
		p.HostKeyFP = tunnel.HostKeyFP()
	}

	var sessionToken string
	switch p.TokenMode {
	case TokenModeDynamic:
		discURL, tok, err := FetchRemoteToken(ctx, tunnel)
		if err != nil {
			_ = tunnel.Close()
			return nil, err
		}
		if !rawURLSet && discURL != "" {
			p.RemoteURL = discURL
		}
		p.AuthToken = ""
		sessionToken = tok
	case TokenModeCached:
		sessionToken = strings.TrimSpace(p.AuthToken)
		if sessionToken == "" {
			_ = tunnel.Close()
			return nil, errors.New("cached token_mode requires non-empty auth_token")
		}
	default:
		_ = tunnel.Close()
		return nil, fmt.Errorf("unsupported token_mode %q", p.TokenMode)
	}

	c, err := newClientWithTunnel(p, tunnel, sessionToken, true)
	if err != nil {
		_ = tunnel.Close()
		return nil, err
	}
	return c, nil
}

func newClientWithTunnel(profile RemoteProfile, tunnel *SSHTunnel, token string, ownsTunnel bool) (*Client, error) {
	p := profile.WithDefaults()
	u, err := url.Parse(p.RemoteURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("invalid remote_url %q", p.RemoteURL)
	}
	baseURL := strings.TrimRight(u.String(), "/")

	// Only permit TLSSkipVerify for self-signed loopback HTTPS when the SSH host key is pinned.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if p.TLSSkipVerify && strings.EqualFold(u.Scheme, "https") && isLoopbackHostname(u.Hostname()) && strings.TrimSpace(p.HostKeyFP) != "" {
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- explicitly opt-in for pinned SSH loopback HTTPS only
	}

	// SECURITY INVARIANT: Never follow HTTP 3xx redirects through the SSH tunnel,
	// preventing a compromised Hub from pivoting into internal/metadata endpoints (SSRF).
	httpCli := netguard.NewClient(
		netguard.WithDialContext(tunnel.DialContext),
		netguard.WithTLSConfig(tlsCfg),
		netguard.WithMaxIdleConns(8),
		netguard.WithIdleConnTimeout(60*time.Second),
		netguard.WithTLSHandshakeTimeout(10*time.Second),
		netguard.WithTimeout(0),
		netguard.WithResponseHeaderTimeout(0),
		netguard.WithDisableRedirects(),
	)
	tr, _ := httpCli.Transport.(*http.Transport)

	return &Client{
		profile:   p,
		baseURL:   baseURL,
		tunnel:    tunnel,
		ownsTun:   ownsTunnel,
		transport: tr,
		httpCli:   httpCli,
		sseCli:    httpCli,
		token:     strings.TrimSpace(token),
	}, nil
}

func isLoopbackHostname(host string) bool {
	h := strings.TrimSpace(strings.Trim(strings.ToLower(host), "[]"))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// Profile returns a copy of the profile associated with this client.
// When TokenMode == "dynamic", AuthToken is always empty.
func (c *Client) Profile() RemoteProfile {
	p := c.profile
	if p.TokenMode == TokenModeDynamic {
		p.AuthToken = ""
	}
	return p
}

// Connected reports whether the underlying SSH tunnel is currently connected.
func (c *Client) Connected() bool {
	return c != nil && c.tunnel != nil && c.tunnel.Connected()
}

// Reconnect re-establishes the underlying SSH tunnel and refreshes the dynamic token if configured.
func (c *Client) Reconnect(ctx context.Context) error {
	if c == nil || c.tunnel == nil {
		return ErrNotConnected
	}
	if err := c.tunnel.Reconnect(ctx); err != nil {
		return err
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	if c.profile.TokenMode == TokenModeDynamic {
		if _, err := c.refreshDynamicToken(ctx, ""); err != nil {
			return err
		}
	}
	return nil
}

// Close closes idle HTTP connections and tears down the underlying SSH tunnel.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	if c.ownsTun && c.tunnel != nil {
		return c.tunnel.Close()
	}
	return nil
}

func (c *Client) currentToken() string {
	c.tokenMu.RLock()
	defer c.tokenMu.RUnlock()
	return c.token
}

func (c *Client) refreshDynamicToken(ctx context.Context, failedToken string) (string, error) {
	if c.profile.TokenMode != TokenModeDynamic {
		return "", ErrUnauthorized
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	// Deduplicate concurrent 401 token refreshes: if another goroutine already
	// rotated c.token while we waited on refreshMu, reuse it without spawning
	// another SSH exec session (avoiding OpenSSH MaxSessions exhaustion).
	if failedToken != "" {
		if cur := c.currentToken(); cur != "" && cur != failedToken {
			return cur, nil
		}
	}

	_, tok, err := FetchRemoteToken(ctx, c.tunnel)
	if err != nil {
		return "", err
	}
	c.tokenMu.Lock()
	c.token = tok
	c.tokenMu.Unlock()
	return tok, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any, timeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var bodyBytes []byte
	if reqBody != nil {
		var err error
		bodyBytes, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request for %s: %w", path, err)
		}
	}

	resp, err := c.doAuthenticated(ctx, method, path, bodyBytes, "application/json", c.httpCli)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseSize))
	if err != nil {
		return fmt.Errorf("read response from %s: %w", path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(path, resp.StatusCode, raw)
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode response from %s: %w", path, err)
	}
	return nil
}

func (c *Client) doAuthenticated(
	ctx context.Context,
	method, path string,
	bodyBytes []byte,
	accept string,
	httpClient *http.Client,
) (*http.Response, error) {
	endpoint := c.baseURL + path

	sendOnce := func(tok string) (*http.Response, error) {
		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if len(bodyBytes) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return httpClient.Do(req)
	}

	usedTok := c.currentToken()
	resp, err := sendOnce(usedTok)
	if err != nil {
		return nil, err
	}

	// Auto-refresh dynamic token ONCE on HTTP 401 (e.g. after Hub ephemeral token rotation).
	if resp.StatusCode == http.StatusUnauthorized && c.profile.TokenMode == TokenModeDynamic {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		newTok, refErr := c.refreshDynamicToken(ctx, usedTok)
		if refErr != nil {
			return nil, &APIError{
				StatusCode: http.StatusUnauthorized,
				Endpoint:   path,
				Message:    fmt.Sprintf("unauthorized and token refresh failed: %v", refErr),
			}
		}
		return sendOnce(newTok)
	}
	return resp, nil
}

func decodeAPIError(endpoint string, status int, raw []byte) error {
	var envelope struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	msg := ""
	if json.Unmarshal(raw, &envelope) == nil {
		msg = strings.TrimSpace(envelope.Error)
		if msg == "" {
			msg = strings.TrimSpace(envelope.Message)
		}
	}
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
		if runes := []rune(msg); len(runes) > 256 {
			msg = string(runes[:256])
		}
	}
	return &APIError{
		StatusCode: status,
		Endpoint:   endpoint,
		Message:    msg,
	}
}

// Health checks GET /api/health through the SSH tunnel.
func (c *Client) Health(ctx context.Context) error {
	var res struct {
		OK bool   `json:"ok"`
		DB string `json:"db"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/health", nil, &res, defaultAPITimeout); err != nil {
		return err
	}
	if !res.OK {
		return fmt.Errorf("hub unhealthy (db=%s)", res.DB)
	}
	return nil
}

// Overview fetches the Hub overview snapshot from GET /api/overview.
func (c *Client) Overview(ctx context.Context) (*Overview, error) {
	var ov Overview
	if err := c.doJSON(ctx, http.MethodGet, "/api/overview", nil, &ov, defaultAPITimeout); err != nil {
		return nil, err
	}
	if ov.Version == "" && c.profile.LastHubVersion != "" {
		ov.Version = c.profile.LastHubVersion
	} else {
		ov.Version = SanitizeRemoteText(ov.Version)
	}
	ov.LatestVersion = SanitizeRemoteText(ov.LatestVersion)
	return &ov, nil
}

// MetricsHistory fetches survival metrics time-series from GET /api/metrics/history.
func (c *Client) MetricsHistory(ctx context.Context, nodeID string, minutes, limit int) ([]core.SurvivalMetrics, error) {
	q := url.Values{}
	if strings.TrimSpace(nodeID) != "" {
		q.Set("node_id", strings.TrimSpace(nodeID))
	}
	if minutes > 0 {
		q.Set("minutes", strconv.Itoa(minutes))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/metrics/history"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var items []core.SurvivalMetrics
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items, defaultAPITimeout); err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.SurvivalMetrics{}
	}
	return items, nil
}

// Nodes lists enrolled nodes from GET /api/nodes.
func (c *Client) Nodes(ctx context.Context) ([]NodeOverview, error) {
	var nodes []NodeOverview
	if err := c.doJSON(ctx, http.MethodGet, "/api/nodes", nil, &nodes, defaultAPITimeout); err != nil {
		return nil, err
	}
	if nodes == nil {
		nodes = []NodeOverview{}
	}
	return nodes, nil
}

// Incidents lists incidents from GET /api/incidents with optional filters.
func (c *Client) Incidents(ctx context.Context, nodeID, status string, limit int) ([]core.Incident, error) {
	q := url.Values{}
	if strings.TrimSpace(nodeID) != "" {
		q.Set("node_id", strings.TrimSpace(nodeID))
	}
	if strings.TrimSpace(status) != "" {
		q.Set("status", strings.TrimSpace(status))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/incidents"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var items []core.Incident
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items, defaultAPITimeout); err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.Incident{}
	}
	return items, nil
}

// IncidentDetail fetches an incident along with its agent reasoning steps and evidence from GET /api/incidents/{id}.
func (c *Client) IncidentDetail(ctx context.Context, id string) (*IncidentDetail, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("incident id is required")
	}
	path := "/api/incidents/" + url.PathEscape(id)
	var detail IncidentDetail
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &detail, defaultAPITimeout); err != nil {
		return nil, err
	}
	if detail.AgentSteps == nil {
		detail.AgentSteps = []core.AgentStep{}
	}
	if detail.Evidence == nil {
		detail.Evidence = []core.EvidenceItem{}
	}
	return &detail, nil
}

// ResolveIncident triggers remediation/resolution for an incident via POST /api/incidents/{id}/resolve.
func (c *Client) ResolveIncident(ctx context.Context, id string) (*ActionResponse, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("incident id is required")
	}
	path := "/api/incidents/" + url.PathEscape(id) + "/resolve"
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodPost, path, map[string]any{}, &raw, longAPITimeout); err != nil {
		return nil, err
	}

	var resp ActionResponse
	_ = json.Unmarshal(raw, &resp)

	// The Hub's handleResolveIncident returns core.Incident directly at top level.
	if resp.Incident == nil {
		var inc core.Incident
		if err := json.Unmarshal(raw, &inc); err == nil && inc.ID != "" {
			resp.Incident = &inc
			resp.ID = inc.ID
			resp.Status = inc.Status
			resp.OK = true
			if resp.Message == "" {
				resp.Message = fmt.Sprintf("incident %s %s", inc.ID, inc.Status)
			}
		}
	} else {
		resp.OK = true
		if resp.ID == "" {
			resp.ID = resp.Incident.ID
		}
		if resp.Status == "" {
			resp.Status = resp.Incident.Status
		}
	}
	if resp.ID == "" {
		resp.ID = id
	}
	return &resp, nil
}

// AnalyzeIncident triggers on-demand LLM triage and remediation planning for an incident
// via POST /api/incidents/{id}/analyze.
func (c *Client) AnalyzeIncident(ctx context.Context, id string) (*core.Incident, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("incident id is required")
	}
	path := "/api/incidents/" + url.PathEscape(id) + "/analyze"
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodPost, path, map[string]any{}, &raw, longAPITimeout); err != nil {
		return nil, err
	}

	var envelope struct {
		OK       bool           `json:"ok"`
		Incident *core.Incident `json:"incident"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.Incident != nil {
		return envelope.Incident, nil
	}

	var direct core.Incident
	if err := json.Unmarshal(raw, &direct); err == nil && direct.ID != "" {
		return &direct, nil
	}
	return nil, fmt.Errorf("decode response from %s: missing incident payload", path)
}

// MuteIncident mutes an incident via POST /api/incidents/{id}/mute.
func (c *Client) MuteIncident(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("incident id is required")
	}
	path := "/api/incidents/" + url.PathEscape(id) + "/mute"
	return c.doJSON(ctx, http.MethodPost, path, map[string]any{}, nil, defaultAPITimeout)
}

// TrustIncident creates a trust rule and ignores the incident via POST /api/incidents/{id}/trust.
func (c *Client) TrustIncident(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("incident id is required")
	}
	path := "/api/incidents/" + url.PathEscape(id) + "/trust"
	return c.doJSON(ctx, http.MethodPost, path, map[string]any{}, nil, defaultAPITimeout)
}

// Vulns lists vulnerability findings from GET /api/vulns.
func (c *Client) Vulns(ctx context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	q := url.Values{}
	if strings.TrimSpace(nodeID) != "" {
		q.Set("node_id", strings.TrimSpace(nodeID))
	}
	if strings.TrimSpace(status) != "" {
		q.Set("status", strings.TrimSpace(status))
	}
	path := "/api/vulns"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var items []core.VulnFinding
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items, defaultAPITimeout); err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.VulnFinding{}
	}
	return items, nil
}

// ScanVulns triggers an on-demand vulnerability scan via POST /api/vulns/scan.
func (c *Client) ScanVulns(ctx context.Context, nodeID string) error {
	var body any
	if strings.TrimSpace(nodeID) != "" {
		body = map[string]string{"node_id": strings.TrimSpace(nodeID)}
	}
	return c.doJSON(ctx, http.MethodPost, "/api/vulns/scan", body, nil, longAPITimeout)
}

// QuarantineVuln quarantines a vulnerable service via POST /api/vulns/{id}/quarantine.
func (c *Client) QuarantineVuln(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("vuln id is required")
	}
	path := "/api/vulns/" + url.PathEscape(id) + "/quarantine"
	return c.doJSON(ctx, http.MethodPost, path, map[string]any{}, nil, defaultAPITimeout)
}

// AcceptVuln accepts risk for a vulnerability finding via POST /api/vulns/{id}/accept.
func (c *Client) AcceptVuln(ctx context.Context, id string, days int, note string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("vuln id is required")
	}
	path := "/api/vulns/" + url.PathEscape(id) + "/accept"
	body := map[string]any{
		"days": days,
		"note": strings.TrimSpace(note),
	}
	return c.doJSON(ctx, http.MethodPost, path, body, nil, defaultAPITimeout)
}

// PlanVulnPatch requests a dry-run simulation and AI/Tier-0 safety review for
// patching a vulnerable OS package via POST /api/vulns/{id}/patch-plan.
func (c *Client) PlanVulnPatch(ctx context.Context, id string) (*core.VulnPatchPlan, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("vuln id is required")
	}
	path := "/api/vulns/" + url.PathEscape(id) + "/patch-plan"
	var out core.VulnPatchPlan
	if err := c.doJSON(ctx, http.MethodPost, path, map[string]any{}, &out, longAPITimeout); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApplyVulnPatch executes a confirmed targeted OS package upgrade via
// POST /api/vulns/{id}/patch with a 5m timeout.
func (c *Client) ApplyVulnPatch(ctx context.Context, id string) (*core.VulnPatchResult, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("vuln id is required")
	}
	path := "/api/vulns/" + url.PathEscape(id) + "/patch"
	var out core.VulnPatchResult
	if err := c.doJSON(ctx, http.MethodPost, path, map[string]any{}, &out, 5*time.Minute); err != nil {
		return nil, err
	}
	return &out, nil
}

// Ports lists listening port exposures from GET /api/ports.
func (c *Client) Ports(ctx context.Context, nodeID string) ([]core.PortExposure, error) {
	path := "/api/ports"
	if strings.TrimSpace(nodeID) != "" {
		path += "?node_id=" + url.QueryEscape(strings.TrimSpace(nodeID))
	}
	var items []core.PortExposure
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items, defaultAPITimeout); err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.PortExposure{}
	}
	return items, nil
}

// Services lists monitored systemd/Docker services from GET /api/services.
func (c *Client) Services(ctx context.Context, nodeID string) ([]core.ServiceStatus, error) {
	path := "/api/services"
	if strings.TrimSpace(nodeID) != "" {
		path += "?node_id=" + url.QueryEscape(strings.TrimSpace(nodeID))
	}
	var items []core.ServiceStatus
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items, defaultAPITimeout); err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.ServiceStatus{}
	}
	return items, nil
}

// ListCronJobs lists discovered cron jobs and systemd timers from GET /api/cron.
func (c *Client) ListCronJobs(ctx context.Context, nodeID string) (*CronListResponse, error) {
	path := "/api/cron"
	if nid := strings.TrimSpace(nodeID); nid != "" {
		path += "?node=" + url.QueryEscape(nid)
	}
	var resp CronListResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp, defaultAPITimeout); err != nil {
		return nil, err
	}
	if resp.CronJobs == nil {
		resp.CronJobs = []core.CronJob{}
	}
	return &resp, nil
}

// AuditActions lists recent remediation audit actions from GET /api/audit.
func (c *Client) AuditActions(ctx context.Context, limit int) ([]core.ActionRecord, error) {
	path := "/api/audit"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var items []core.ActionRecord
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &items, defaultAPITimeout); err != nil {
		return nil, err
	}
	if items == nil {
		items = []core.ActionRecord{}
	}
	return items, nil
}

// UndoAudit reverts an applied remediation action via POST /api/audit/{id}/undo.
func (c *Client) UndoAudit(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("audit action id is required")
	}
	path := "/api/audit/" + url.PathEscape(id) + "/undo"
	return c.doJSON(ctx, http.MethodPost, path, map[string]any{}, nil, defaultAPITimeout)
}

// TriggerScan runs an immediate deterministic security & survival scan via POST /api/scan.
func (c *Client) TriggerScan(ctx context.Context, nodeID string) error {
	var body any
	if strings.TrimSpace(nodeID) != "" {
		body = map[string]string{"node_id": strings.TrimSpace(nodeID)}
	}
	return c.doJSON(ctx, http.MethodPost, "/api/scan", body, nil, longAPITimeout)
}

// TriggerHunt starts an AI threat hunt via POST /api/hunt and returns any resulting incident.
func (c *Client) TriggerHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	body := map[string]string{}
	if strings.TrimSpace(nodeID) != "" {
		body["node_id"] = strings.TrimSpace(nodeID)
	}
	var res struct {
		OK       bool           `json:"ok"`
		Incident *core.Incident `json:"incident"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/hunt", body, &res, longAPITimeout); err != nil {
		return nil, err
	}
	return res.Incident, nil
}

// TriggerClean runs AI disk hygiene analysis via POST /api/clean and returns any resulting incident.
func (c *Client) TriggerClean(ctx context.Context, nodeID string) (*core.Incident, error) {
	body := map[string]string{}
	if strings.TrimSpace(nodeID) != "" {
		body["node_id"] = strings.TrimSpace(nodeID)
	}
	var res struct {
		OK       bool           `json:"ok"`
		Incident *core.Incident `json:"incident"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/clean", body, &res, longAPITimeout); err != nil {
		return nil, err
	}
	return res.Incident, nil
}

// Ask submits a read-only operator question to the AI agent via POST /api/ask.
func (c *Client) Ask(ctx context.Context, nodeID, prompt string) (string, error) {
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		return "", errors.New("prompt is required")
	}
	body := map[string]string{
		"node_id": strings.TrimSpace(nodeID),
		"prompt":  prompt,
	}
	var res struct {
		NodeID string `json:"node_id"`
		Answer string `json:"answer"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/ask", body, &res, longAPITimeout); err != nil {
		return "", err
	}
	return res.Answer, nil
}

// SetKillSwitch pauses or resumes automated AI agent operations via POST /api/killswitch.
func (c *Client) SetKillSwitch(ctx context.Context, paused bool) (bool, error) {
	body := map[string]any{
		"paused": paused,
	}
	var res struct {
		OK     bool `json:"ok"`
		Paused bool `json:"paused"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/killswitch", body, &res, defaultAPITimeout); err != nil {
		return false, err
	}
	return res.Paused, nil
}

// GetAutonomousMode queries GET /api/autonomy on the remote Hub.
func (c *Client) GetAutonomousMode(ctx context.Context) (bool, error) {
	var res struct {
		AutonomousMode bool `json:"autonomous_mode"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/autonomy", nil, &res, defaultAPITimeout); err != nil {
		return false, err
	}
	return res.AutonomousMode, nil
}

// SetAutonomousMode toggles opt-in Autonomous Sentinel Mode via POST /api/autonomy.
func (c *Client) SetAutonomousMode(ctx context.Context, enabled bool) (bool, error) {
	body := map[string]any{
		"autonomous_mode": enabled,
	}
	var res struct {
		OK             bool `json:"ok"`
		AutonomousMode bool `json:"autonomous_mode"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/autonomy", body, &res, defaultAPITimeout); err != nil {
		return false, err
	}
	return res.AutonomousMode, nil
}

// GetAIMode queries GET /api/ai-mode on the remote Hub.
func (c *Client) GetAIMode(ctx context.Context) (string, error) {
	var res struct {
		AIMode string `json:"ai_mode"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/ai-mode", nil, &res, defaultAPITimeout); err != nil {
		return "", err
	}
	return strings.TrimSpace(res.AIMode), nil
}

// SetAIMode updates the AI coverage & depth mode ("eco", "balanced", or "deep")
// via POST /api/ai-mode.
func (c *Client) SetAIMode(ctx context.Context, mode string) (string, error) {
	body := map[string]any{
		"ai_mode": strings.ToLower(strings.TrimSpace(mode)),
	}
	var res struct {
		OK     bool   `json:"ok"`
		AIMode string `json:"ai_mode"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/ai-mode", body, &res, defaultAPITimeout); err != nil {
		return "", err
	}
	return strings.TrimSpace(res.AIMode), nil
}

// SetWorkWindow activates a deployment maintenance window via POST /api/work.
func (c *Client) SetWorkWindow(ctx context.Context, minutes int) error {
	body := map[string]int{"minutes": minutes}
	return c.doJSON(ctx, http.MethodPost, "/api/work", body, nil, defaultAPITimeout)
}

// Stream subscribes to the Hub's real-time Server-Sent Event stream (GET /api/stream)
// over the SSH tunnel and invokes onEvent for each received event until ctx is canceled
// or the stream closes.
func (c *Client) Stream(ctx context.Context, onEvent func(StreamEvent)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	const path = "/api/stream"
	resp, err := c.doAuthenticated(ctx, http.MethodGet, path, nil, "text/event-stream", c.sseCli)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return decodeAPIError(path, resp.StatusCode, raw)
	}

	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	var eventName string
	var dataLines []string
	var eventBytes int

	dispatch := func() {
		if eventName == "" && len(dataLines) == 0 {
			return
		}
		rawData := strings.Join(dataLines, "\n")
		ev := parseSSEEvent(eventName, rawData)
		eventName = ""
		dataLines = dataLines[:0]
		eventBytes = 0
		if onEvent != nil {
			onEvent(ev)
		}
	}

	for {
		line, err := readBoundedLine(reader, maxSSELineBytes)
		if errors.Is(err, ErrStreamOverflow) {
			return ErrStreamOverflow
		}
		if len(line) > 0 {
			line = strings.TrimRight(line, "\r\n")
			switch {
			case line == "":
				dispatch()
			case strings.HasPrefix(line, ":"):
				// SSE keepalive/comment; ignore.
			case strings.HasPrefix(line, "event:"):
				nextName := strings.TrimSpace(strings.TrimPrefix(line, "event:"))
				nextBytes := eventBytes - len(eventName) + len(nextName)
				if nextBytes > maxSSEEventBytes {
					return ErrStreamOverflow
				}
				eventName = nextName
				eventBytes = nextBytes
			case strings.HasPrefix(line, "data:"):
				val := strings.TrimPrefix(line, "data:")
				val = strings.TrimPrefix(val, " ")
				add := len(val)
				if len(dataLines) > 0 {
					add++ // newline separator inserted by strings.Join
				}
				if eventBytes+add > maxSSEEventBytes {
					return ErrStreamOverflow
				}
				eventBytes += add
				dataLines = append(dataLines, val)
			}
		}
		if err != nil {
			if len(line) == 0 && (eventName != "" || len(dataLines) > 0) {
				dispatch()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
}

// readBoundedLine reads up to the next '\n' (inclusive) using bufio.Reader.ReadSlice
// while strictly capping the buffered line at maxBytes to prevent OOM DoS.
func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, err := r.ReadSlice('\n')
		if buf.Len()+len(frag) > maxBytes {
			return "", ErrStreamOverflow
		}
		if err == nil {
			if buf.Len() == 0 {
				return string(frag), nil
			}
			buf.Write(frag)
			return buf.String(), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			buf.Write(frag)
			continue
		}
		if buf.Len() == 0 {
			return string(frag), err
		}
		buf.Write(frag)
		return buf.String(), err
	}
}

func parseSSEEvent(eventName, rawData string) StreamEvent {
	ev := StreamEvent{
		Event:   strings.TrimSpace(eventName),
		RawData: rawData,
	}
	if strings.TrimSpace(rawData) != "" {
		var bus struct {
			Type       string          `json:"type"`
			NodeID     string          `json:"node_id"`
			IncidentID string          `json:"incident_id"`
			Payload    json.RawMessage `json:"payload"`
			TS         time.Time       `json:"ts"`
		}
		if err := json.Unmarshal([]byte(rawData), &bus); err == nil {
			ev.Type = strings.TrimSpace(bus.Type)
			ev.NodeID = strings.TrimSpace(bus.NodeID)
			ev.IncidentID = strings.TrimSpace(bus.IncidentID)
			ev.Payload = bus.Payload
			ev.TS = bus.TS
		}
	}
	if ev.Type == "" {
		ev.Type = ev.Event
	}
	if ev.Event == "" {
		ev.Event = ev.Type
	}
	if ev.Event == "" {
		ev.Event = "message"
	}
	if ev.Type == "" {
		ev.Type = ev.Event
	}
	return ev
}
