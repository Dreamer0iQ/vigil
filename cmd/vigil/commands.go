//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"vigil/internal/agent"
	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
)

type statusStore interface {
	CountIncidentsByStatus(ctx context.Context) (map[string]int, error)
	GetDailySpend(ctx context.Context, date string) (*core.DailySpend, error)
	Close() error
}

var statusStoreOpenFn = func(ctx context.Context, target string) (statusStore, error) {
	return store.OpenTargetReadOnly(ctx, target, 2)
}

func dbDriverDisplayName(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite3":
		return "SQLite"
	case "postgres", "postgresql", "pg":
		return "PostgreSQL"
	default:
		return "Database"
	}
}

// resolveLocalWebToken resolves the bearer token for local CLI calls to the vigil daemon:
// cfg.Web.AuthToken -> env VIGIL_WEB_TOKEN -> <DataDir>/ephemeral_web_token.
func resolveLocalWebToken(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if tok := strings.TrimSpace(cfg.Web.AuthToken); tok != "" {
		return tok
	}
	if env := strings.TrimSpace(os.Getenv("VIGIL_WEB_TOKEN")); env != "" {
		return env
	}
	if dataDir := strings.TrimSpace(cfg.DataDir); dataDir != "" {
		if root, rErr := os.OpenRoot(filepath.Clean(dataDir)); rErr == nil {
			defer func() { _ = root.Close() }()
			if b, readErr := root.ReadFile("ephemeral_web_token"); readErr == nil {
				return strings.TrimSpace(string(b))
			}
		}
	}
	return ""
}

type statusJSONReport struct {
	Role           core.Role `json:"role"`
	NodeName       string    `json:"node_name"`
	DataDir        string    `json:"data_dir"`
	Status         string    `json:"status"`
	CPUPct         float64   `json:"cpu_pct"`
	MemPct         float64   `json:"mem_pct"`
	DiskPct        float64   `json:"disk_pct"`
	ListeningPorts int       `json:"listening_ports"`
	Services       int       `json:"services"`
	OpenIncidents  *int      `json:"open_incidents,omitempty"`
	DailySpendUSD  *float64  `json:"daily_spend_usd,omitempty"`
	DailyBudgetUSD float64   `json:"daily_budget_usd,omitempty"`
}

func runStatus(cfgPath string, args []string) error {
	jsonOut := false
	for _, a := range args {
		switch strings.TrimSpace(a) {
		case "-h", "--help", "-help":
			fmt.Fprintln(os.Stdout, "Usage: vigil status [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Show live survival snapshot, listening ports, services, open incidents, and daily LLM spend.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --json    Output machine-readable JSON")
			return nil
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil status [--json])", a)
		}
	}
	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	guard := policy.NewGuard(cfg)
	survival := collector.NewSurvivalCollector(cfg.NodeName, 10*time.Second, guard)
	exposure := collector.NewExposureCollector(cfg.NodeName, 30*time.Second)
	services := collector.NewServicesCollector(cfg.NodeName, 30*time.Second)

	_, _ = survival.Collect(ctx)
	_, _ = exposure.Collect(ctx)
	_, _ = services.Collect(ctx)

	m := survival.Latest()
	ports := exposure.LatestPorts()
	svcs := services.LatestServices()

	var (
		openIncidents *int
		dailySpend    *core.DailySpend
	)
	// Best-effort read-only lookup of open incidents and today's LLM spend for solo/hub roles.
	// When driver is sqlite and the DB file does not exist yet, skip opening so `vigil status`
	// never creates an empty SQLite file.
	if cfg.Role != core.RoleNode {
		shouldOpenDB := true
		if cfg.EffectiveDBDriver() == "sqlite" {
			dbPath := filepath.Clean(cfg.EffectiveDBPath())
			// #nosec G703 -- local SQLite DB path from operator config
			if _, statErr := os.Stat(dbPath); statErr != nil {
				shouldOpenDB = false
			}
		}
		if shouldOpenDB {
			stCtx, stCancel := context.WithTimeout(ctx, 3*time.Second)
			if dbStore, oErr := statusStoreOpenFn(stCtx, cfg.EffectiveDBTarget()); oErr == nil {
				if counts, cErr := dbStore.CountIncidentsByStatus(stCtx); cErr == nil {
					n := counts[core.IncidentStatusOpen] + counts[core.IncidentStatusResolving]
					openIncidents = &n
				}
				today := time.Now().UTC().Format("2006-01-02")
				if spend, sErr := dbStore.GetDailySpend(stCtx, today); sErr == nil && spend != nil {
					dailySpend = spend
				}
				_ = dbStore.Close()
			}
			stCancel()
		}
	}

	if jsonOut {
		statusStr := string(m.Status)
		if statusStr == "" {
			statusStr = string(core.SurvivalOK)
		}
		var memPct float64
		if m.MemTotalBytes > 0 && m.MemAvailBytes < m.MemTotalBytes {
			memPct = math.Round(float64(m.MemTotalBytes-m.MemAvailBytes)/float64(m.MemTotalBytes)*10000) / 100
		}
		report := statusJSONReport{
			Role:           cfg.Role,
			NodeName:       cfg.NodeName,
			DataDir:        cfg.DataDir,
			Status:         statusStr,
			CPUPct:         math.Round(m.CPUPct*100) / 100,
			MemPct:         memPct,
			DiskPct:        math.Round(m.DiskPct*100) / 100,
			ListeningPorts: len(ports),
			Services:       len(svcs),
			OpenIncidents:  openIncidents,
		}
		if dailySpend != nil {
			usd := dailySpend.TotalUSD
			report.DailySpendUSD = &usd
			report.DailyBudgetUSD = cfg.Provider.DailyBudgetUSD
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		return enc.Encode(report)
	}

	st.Header(os.Stdout, fmt.Sprintf("status  role=%s  node=%s", cfg.Role, cfg.NodeName))

	// Survival summary.
	st.Section(os.Stdout, "Survival")
	statusColor := st.Green(strings.ToUpper(string(m.Status)))
	if m.Status == core.SurvivalPressure {
		statusColor = st.Yellow(strings.ToUpper(string(m.Status)))
	} else if m.Status == core.SurvivalCritical {
		statusColor = st.Red(strings.ToUpper(string(m.Status)))
	}

	tw := cli.NewTable(os.Stdout)
	fmt.Fprintf(tw, "  Health\t%s\n", statusColor)
	fmt.Fprintf(tw, "  PSI (10s)\tcpu=%.2f%%  mem=%.2f%%  io=%.2f%%\n", m.PSI.CPU.SomeAvg10, m.PSI.Mem.SomeAvg10, m.PSI.IO.SomeAvg10)
	fmt.Fprintf(tw, "  Load / CPU\t%.2f %.2f %.2f (%d cores)  cpu=%.1f%%  iowait=%.1f%%  steal=%.1f%%\n",
		m.Load1, m.Load5, m.Load15, m.NProc, m.CPUPct, m.IOWaitPct, m.StealPct)
	memNote := ""
	if m.MemLeakMBPerMin > 0.1 {
		memNote = fmt.Sprintf("  trend=+%.1fMB/min", m.MemLeakMBPerMin)
	}
	fmt.Fprintf(tw, "  Memory\t%s avail / %s total%s\n", cli.HumanBytes(m.MemAvailBytes), cli.HumanBytes(m.MemTotalBytes), memNote)
	fmt.Fprintf(tw, "  Disk /\t%.1f%% used (%s free)  inodes=%.1f%%\n", m.DiskPct, cli.HumanBytes(m.DiskFreeBytes), m.InodesPct)
	if m.ConntrackMax > 0 {
		fmt.Fprintf(tw, "  Conntrack\t%d / %d\n", m.ConntrackCount, m.ConntrackMax)
	}
	_ = tw.Flush()

	if len(m.TopMem) > 0 || len(m.TopCPU) > 0 {
		st.Section(os.Stdout, "Top Offenders")
		tw = cli.NewTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", st.Dim("PID"), st.Dim("NAME"), st.Dim("CPU%"), st.Dim("RSS"))
		shown := map[int]struct{}{}
		for _, p := range append(m.TopCPU, m.TopMem...) {
			if _, ok := shown[p.PID]; ok || len(shown) >= 5 {
				continue
			}
			shown[p.PID] = struct{}{}
			fmt.Fprintf(tw, "  %d\t%s\t%.1f\t%s\n", p.PID, cli.Truncate(cli.CleanTerm(p.Name), 24), p.CPUPct, cli.HumanBytes(p.RSSBytes))
		}
		_ = tw.Flush()
	}

	// Exposed ports.
	st.Section(os.Stdout, fmt.Sprintf("Listening Ports (%d)", len(ports)))
	if len(ports) == 0 {
		fmt.Fprintf(os.Stdout, "  %s\n", st.Dim("none detected"))
	} else {
		tw = cli.NewTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", st.Dim("ADDR"), st.Dim("SCOPE"), st.Dim("PID"), st.Dim("PROCESS"), st.Dim("FLAGS"))
		for _, p := range ports {
			scope := "local"
			if p.Public {
				scope = st.Yellow("public")
			}
			flags := strings.Join(p.Warnings, ",")
			if p.OpenProxy {
				flags = st.Red("OPEN_PROXY")
			} else if p.LoopbackSSRF {
				flags = st.Red("SSRF")
			}
			fmt.Fprintf(tw, "  %s:%d\t%s\t%d\t%s\t%s\n", p.LocalAddr, p.Port, scope, p.PID, cli.Truncate(cli.CleanTerm(p.ProcessName), 20), cli.CleanTerm(flags))
		}
		_ = tw.Flush()
	}

	// Services.
	st.Section(os.Stdout, fmt.Sprintf("Services (%d)", len(svcs)))
	if len(svcs) == 0 {
		fmt.Fprintf(os.Stdout, "  %s\n", st.Dim("none detected"))
	} else {
		tw = cli.NewTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", st.Dim("KIND"), st.Dim("NAME"), st.Dim("STATE"), st.Dim("FLAGS"))
		limit := len(svcs)
		if limit > 15 {
			limit = 15
		}
		for _, s := range svcs[:limit] {
			state := cli.CleanTerm(s.State)
			if s.Active && s.Healthy {
				state = st.Green(state)
			} else if !s.Active {
				state = st.Yellow(state)
			}
			var fl []string
			if s.Privileged {
				fl = append(fl, "privileged")
			}
			if s.DockerSockMounted {
				fl = append(fl, "docker.sock")
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", cli.CleanTerm(s.Kind), cli.Truncate(cli.CleanTerm(s.Name), 32), state, strings.Join(fl, ","))
		}
		_ = tw.Flush()
	}

	if openIncidents != nil {
		st.Section(os.Stdout, "Incidents")
		if *openIncidents > 0 {
			fmt.Fprintf(os.Stdout, "  Open incidents\t%s\n", st.Yellow(fmt.Sprintf("%d", *openIncidents)))
		} else {
			fmt.Fprintf(os.Stdout, "  Open incidents\t%s\n", st.Green("0"))
		}
	}

	if dailySpend != nil {
		st.Section(os.Stdout, "LLM Spend (UTC Today)")
		fmt.Fprintf(os.Stdout, "  $%.4f / $%.2f  (%d calls, %d in, %d out, %d cached)\n",
			dailySpend.TotalUSD, cfg.Provider.DailyBudgetUSD, dailySpend.Calls, dailySpend.TokensIn, dailySpend.TokensOut, dailySpend.CachedTokens)
	}

	if hintVer := cli.CachedUpdateHintVersion(Version, "", true); hintVer != "" {
		fmt.Fprintf(os.Stdout, "\n%s\n", st.Dim(fmt.Sprintf("↑ vigil %s available — run 'sudo vigil upd' to update", cli.CleanTerm(hintVer))))
	}

	return nil
}

func runScan(cfgPath string) error {
	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	st.Header(os.Stdout, fmt.Sprintf("scan  node=%s", cfg.NodeName))
	guard := policy.NewGuard(cfg)
	watchLogs := app.DefaultWatchLogs(cfg)
	exposure := collector.NewExposureCollector(cfg.NodeName, 30*time.Second)
	vulns := collector.NewVulnsCollector(cfg.NodeName, 6*time.Hour, filepath.Join(cfg.DataDir, "vulns-cache.json"))
	vulns.SetPortsProvider(exposure.LatestPorts)

	cols := []core.Collector{
		collector.NewSurvivalCollector(cfg.NodeName, 10*time.Second, guard),
		exposure,
		collector.NewServicesCollector(cfg.NodeName, 30*time.Second),
		collector.NewIntrusionCollector(cfg.NodeName, 60*time.Second, guard, cfg.Security.CanaryPaths, watchLogs),
		collector.NewDDOSLogsCollector(cfg.NodeName, 15*time.Second, guard, watchLogs, app.DefaultAccessLogs()),
		vulns,
	}

	var all []core.Signal
	var vulnErr error
	for _, c := range cols {
		sigs, cErr := c.Collect(ctx)
		if cErr != nil {
			if c.Name() == vulns.Name() {
				vulnErr = cErr
			}
			st.Warn(os.Stdout, "%s collector error: %v", c.Name(), cErr)
			continue
		}
		all = append(all, sigs...)
	}

	// Best-effort reconcile vuln findings into the local store when running solo/hub.
	if cfg.Role != core.RoleNode {
		findings := vulns.LatestVulns()
		if len(findings) > 0 || vulnErr == nil {
			dbCtx, dbCancel := context.WithTimeout(ctx, 5*time.Second)
			if dbStore, oErr := store.OpenTarget(dbCtx, cfg.EffectiveDBTarget(), 2); oErr == nil {
				if syncer, ok := dbStore.(core.VulnSyncStore); ok {
					_, _ = syncer.SyncNodeVulns(dbCtx, cfg.NodeName, findings, vulnErr == nil)
				} else {
					for i := range findings {
						f := findings[i]
						_ = dbStore.UpsertVuln(dbCtx, &f)
					}
				}
				_ = dbStore.Close()
			}
			dbCancel()
		}
	}

	if len(all) == 0 {
		st.OK(os.Stdout, "clean — zero findings across exposure, services, intrusion, survival, ddos/logs, and vulns")
		return nil
	}

	tw := cli.NewTable(os.Stdout)
	fmt.Fprintf(tw, "  %s\t%s\t%s\n", st.Dim("SEVERITY"), st.Dim("SOURCE"), st.Dim("FINDING"))
	for _, sig := range all {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", cli.SeverityBadge(st, cli.CleanTerm(string(sig.Severity))), cli.CleanTerm(sig.Source), cli.Truncate(cli.CleanTerm(sig.Title), 72))
	}
	_ = tw.Flush()
	fmt.Fprintf(os.Stdout, "\n  %d finding(s)\n", len(all))
	return nil
}

var huntBuildSubsystems = app.BuildSubsystems

func isLoopbackLLMBaseURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.TrimSuffix(strings.TrimSpace(strings.Trim(strings.ToLower(u.Hostname()), "[]")), ".")
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isKeylessLocalLLMProvider(p config.ProviderConfig) bool {
	switch strings.ToLower(strings.TrimSpace(p.Preset)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	}
	return isLoopbackLLMBaseURL(p.BaseURL)
}

func hasConfiguredLLM(p config.ProviderConfig) bool {
	return strings.TrimSpace(p.APIKey) != "" || isKeylessLocalLLMProvider(p)
}

func runHunt(cfgPath string) error {
	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	st.Header(os.Stdout, fmt.Sprintf("hunt  node=%s", cfg.NodeName))

	if !hasConfiguredLLM(cfg.Provider) {
		st.Warn(os.Stdout, "no LLM API key configured — running deterministic deep security summary")
		st.Info(os.Stdout, "configure with: vigil setup --provider openrouter --api-key <key>")
		fmt.Fprintln(os.Stdout)
		return runScan(cfgPath)
	}

	sub, err := huntBuildSubsystems(ctx, cfg, cfgPath, true)
	if err != nil {
		return err
	}
	defer sub.Close()

	router := llm.NewRouter(cfg.Provider, sub.Store)
	engine := agent.New(router, sub.Registry, sub.Store, sub.Bus)
	st.Info(os.Stdout, "running AI threat hunt via %s (%s)...", cfg.Provider.Preset, cfg.Provider.Model)

	inc, err := engine.RunThreatHunt(ctx, cfg.NodeName)
	if err != nil {
		return fmt.Errorf("threat hunt failed: %w", err)
	}
	if inc == nil {
		st.OK(os.Stdout, "threat hunt finished — no suspicious activity reported")
		return nil
	}

	fmt.Fprintf(os.Stdout, "\n  %s  %s\n", cli.SeverityBadge(st, cli.CleanTerm(string(inc.Severity))), st.Bold(cli.CleanTerm(inc.Title)))
	if inc.Verdict != "" {
		fmt.Fprintf(os.Stdout, "  verdict: %s  action: %s\n", cli.CleanTerm(string(inc.Verdict)), cli.CleanTerm(string(inc.RecommendedAction)))
	}
	if inc.Summary != "" {
		fmt.Fprintf(os.Stdout, "\n  %s\n", cli.CleanTermMultiline(inc.Summary))
	}
	return nil
}

func runVulns(cfgPath string) error {
	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	st.Header(os.Stdout, fmt.Sprintf("vulns  node=%s", cfg.NodeName))
	exposure := collector.NewExposureCollector(cfg.NodeName, 30*time.Second)
	_, _ = exposure.Collect(ctx)
	ports := exposure.LatestPorts()

	vulns := collector.NewVulnsCollector(cfg.NodeName, 6*time.Hour, filepath.Join(cfg.DataDir, "vulns-cache.json"))
	vulns.SetPortsProvider(exposure.LatestPorts)
	pkgs := vulns.CollectInventory(ctx)
	st.Info(os.Stdout, "inventoried %d package(s)/module(s); querying OSV.dev + CISA KEV...", len(pkgs))

	_, cErr := vulns.Collect(ctx)
	if cErr != nil {
		st.Warn(os.Stdout, "vuln check warning: %v", cErr)
	}
	findings := vulns.LatestVulns()
	if len(findings) == 0 {
		st.OK(os.Stdout, "no known vulnerabilities matched")
	} else {
		tw := cli.NewTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			st.Dim("CVE"), st.Dim("CVSS"), st.Dim("KEV"), st.Dim("SCOPE"), st.Dim("PACKAGE"), st.Dim("PATCH"))
		for _, f := range findings {
			kev := st.Dim("-")
			if f.KEV {
				kev = st.Red("KEV")
			}
			scope := "local"
			if f.Exposed {
				scope = st.Red("exposed")
			}
			patch := cli.CleanTerm(f.PatchVersion)
			if patch == "" {
				patch = st.Dim("none")
			}
			fmt.Fprintf(tw, "  %s\t%.1f\t%s\t%s\t%s@%s\t%s\n",
				cli.CleanTerm(f.CVE), f.CVSS, kev, scope, cli.CleanTerm(f.Pkg), cli.CleanTerm(f.Version), patch)
		}
		_ = tw.Flush()
	}

	if cfg.Role != core.RoleNode && (len(findings) > 0 || cErr == nil) {
		driverName := dbDriverDisplayName(cfg.EffectiveDBDriver())
		dbCtx, dbCancel := context.WithTimeout(ctx, 5*time.Second)
		if dbStore, oErr := store.OpenTarget(dbCtx, cfg.EffectiveDBTarget(), 2); oErr == nil {
			if syncer, ok := dbStore.(core.VulnSyncStore); ok {
				reconciled, sErr := syncer.SyncNodeVulns(dbCtx, cfg.NodeName, findings, cErr == nil)
				if sErr != nil {
					st.Warn(os.Stdout, "failed to sync findings to %s: %v", driverName, sErr)
				} else if len(findings) > 0 || reconciled > 0 {
					st.OK(os.Stdout, "synced %d finding(s) to %s (reconciled %d fixed)", len(findings), driverName, reconciled)
				}
			} else {
				saved := 0
				for i := range findings {
					f := findings[i]
					if err := dbStore.UpsertVuln(dbCtx, &f); err == nil {
						saved++
					}
				}
				if saved > 0 {
					st.OK(os.Stdout, "persisted %d finding(s) to %s", saved, driverName)
				}
			}
			_ = dbStore.Close()
		} else if len(findings) > 0 {
			st.Warn(os.Stdout, "%s unavailable — findings not persisted (%s)", driverName, cfg.DisplayDBTarget())
		}
		dbCancel()
	}

	// Highlight older binaries bound to public ports.
	var aged []core.PortExposure
	for _, p := range ports {
		if p.Public && p.BinaryAgeDays >= 90 {
			aged = append(aged, p)
		}
	}
	if len(aged) > 0 {
		st.Section(os.Stdout, "Aged Exposed Binaries (>=90d)")
		for _, p := range aged {
			fmt.Fprintf(os.Stdout, "  %s :%d %s (%.0f days old)\n", st.Yellow(cli.GlyphWarn), p.Port, cli.CleanTerm(p.ProcessName), p.BinaryAgeDays)
		}
	}
	return nil
}

func localDialAddr(listen string) string {
	addr := strings.TrimSpace(listen)
	if addr == "" {
		return "127.0.0.1:9090"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port)
	case "::":
		return net.JoinHostPort("::1", port)
	default:
		return addr
	}
}

func isLoopbackDialAddr(dialAddr string) bool {
	host := dialAddr
	if h, _, err := net.SplitHostPort(dialAddr); err == nil {
		host = h
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type failClosedRoundTripper struct {
	err error
}

func (f failClosedRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// localWebAPIClient returns the base URL, dial address, and HTTP client for talking to
// the local vigil daemon web API, automatically using HTTPS when web.tls_cert_path is set.
// Never uses environment HTTP proxies, never follows redirects, and fails closed if
// web.tls_cert_path is configured but unreadable or invalid.
func localWebAPIClient(cfg *config.Config, timeout time.Duration) (baseURL, dialAddr string, client *http.Client) {
	dialAddr = localDialAddr(cfg.Web.Listen)
	certPath := strings.TrimSpace(cfg.Web.TLSCertPath)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil

	if certPath == "" {
		return "http://" + dialAddr, dialAddr, &http.Client{
			Timeout:       timeout,
			Transport:     tr,
			CheckRedirect: noRedirect,
		}
	}

	var (
		pinnedLeaf  []byte
		certLoadErr error
	)
	// #nosec G703 -- operator-configured local TLS certificate path
	rawPEM, err := os.ReadFile(filepath.Clean(certPath))
	if err != nil {
		certLoadErr = err
	} else {
		for rest := rawPEM; len(rest) > 0; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				if _, pErr := x509.ParseCertificate(block.Bytes); pErr == nil {
					pinnedLeaf = block.Bytes
					break
				}
			}
		}
		if len(pinnedLeaf) == 0 {
			certLoadErr = errors.New("no valid PEM CERTIFICATE block found")
		}
	}

	if len(pinnedLeaf) == 0 {
		// Fail closed: never fall back to InsecureSkipVerify when web.tls_cert_path is unreadable.
		return "https://" + dialAddr, dialAddr, &http.Client{
			Timeout: timeout,
			Transport: failClosedRoundTripper{
				err: fmt.Errorf("refusing unverified TLS connection to %s: cannot load web.tls_cert_path %q: %w", dialAddr, certPath, certLoadErr),
			},
			CheckRedirect: noRedirect,
		}
	}

	// Pin directly to the configured local TLS leaf certificate so domain certs
	// (e.g. Let's Encrypt for vigil.example.com) validate cleanly over 127.0.0.1.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// #nosec G402 -- peer leaf certificate is verified byte-for-byte via VerifyConnection
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pinnedLeaf) {
				return fmt.Errorf("local daemon TLS certificate does not match %s", certPath)
			}
			return nil
		},
	}

	tr.TLSClientConfig = tlsCfg
	return "https://" + dialAddr, dialAddr, &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: noRedirect,
	}
}

func runWork(cfgPath string, args []string) error {
	if len(args) > 0 && isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil work [duration]")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Open a quiet deploy/maintenance window (default 30m; critical/canary/tamper alerts are never muted).")
		return nil
	}
	st := cli.NewStyler(os.Stdout)
	dur := 30 * time.Minute
	if len(args) > 0 {
		parsed, err := time.ParseDuration(args[0])
		if err != nil {
			return fmt.Errorf("invalid duration %q (example: 30m, 2h): %w", args[0], err)
		}
		if parsed <= 0 {
			return fmt.Errorf("duration must be positive (got %s)", parsed)
		}
		dur = parsed
	}
	minutes := int(math.Ceil(dur.Minutes()))
	if minutes < 1 {
		minutes = 1
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	st.Header(os.Stdout, fmt.Sprintf("work window  %s", dur))
	if cfg.Role == core.RoleNode {
		st.Info(os.Stdout, "node role has no local web API; trigger /work %s from Telegram on the hub", dur)
		return nil
	}

	baseURL, dialAddr, client := localWebAPIClient(cfg, 5*time.Second)
	endpoint := baseURL + "/api/work"
	payload, _ := json.Marshal(map[string]any{"minutes": minutes})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// #nosec G704 -- CLI targets locally configured vigil daemon API
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := resolveLocalWebToken(cfg); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// #nosec G704 -- CLI targets locally configured vigil daemon API
	resp, err := client.Do(req)
	if err != nil {
		st.Info(os.Stdout, "vigil daemon not reachable at %s — work window not activated", dialAddr)
		fmt.Fprintf(os.Stdout, "  %s start daemon: vigil start -c %s\n", cli.GlyphArrow, cfgPath)
		fmt.Fprintf(os.Stdout, "  %s or via Telegram: /work %s\n", cli.GlyphArrow, dur)
		fmt.Fprintf(os.Stdout, "  %s note: critical, canary, and tamper alerts are never muted.\n", cli.GlyphArrow)
		return fmt.Errorf("vigil daemon not reachable at %s: %w", dialAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("POST %s returned %d: %s", endpoint, resp.StatusCode, msg)
	}

	var result struct {
		Phase string `json:"phase"`
		Until string `json:"until"`
	}
	_ = json.Unmarshal(body, &result)
	untilText := time.Now().UTC().Add(time.Duration(minutes) * time.Minute).Format("15:04:05")
	if t, tErr := time.Parse(time.RFC3339, result.Until); tErr == nil {
		untilText = t.UTC().Format("15:04:05")
	}
	st.OK(os.Stdout, "work window active for %dm (until %s UTC)", minutes, untilText)
	if result.Phase != "" {
		st.Info(os.Stdout, "phase: %s (critical, canary, and tamper alerts are never muted)", result.Phase)
	}
	return nil
}

func runAutonomy(cfgPath string, args []string) error {
	action, helped, err := parseAutonomyArgs(args)
	if helped || err != nil {
		return err
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	st := cli.NewStyler(os.Stdout)
	st.Header(os.Stdout, "autonomous sentinel mode")
	if cfg.Role == core.RoleNode {
		st.Info(os.Stdout, "node role has no local web API; trigger /auto on|off from Telegram or on the hub")
		return nil
	}

	baseURL, dialAddr, client := localWebAPIClient(cfg, 5*time.Second)
	endpoint := baseURL + "/api/autonomy"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var req *http.Request
	if action == "status" {
		// #nosec G704 -- CLI targets locally configured vigil daemon API
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	} else {
		payload, _ := json.Marshal(map[string]any{"autonomous_mode": action == "on"})
		// #nosec G704 -- CLI targets locally configured vigil daemon API
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		return err
	}
	if tok := resolveLocalWebToken(cfg); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// #nosec G704 -- CLI targets locally configured vigil daemon API
	resp, err := client.Do(req)
	if err != nil {
		if action == "status" {
			st.Info(os.Stdout, "daemon not reachable at %s; config policy.autonomous_mode = %t", dialAddr, cfg.Policy.AutonomousMode)
			return nil
		}
		return fmt.Errorf("vigil daemon not reachable at %s: %w", dialAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("%s returned %d: %s", endpoint, resp.StatusCode, msg)
	}

	var result struct {
		AutonomousMode bool `json:"autonomous_mode"`
	}
	_ = json.Unmarshal(body, &result)
	if result.AutonomousMode {
		st.OK(os.Stdout, "Autonomous Sentinel Mode: ON")
	} else {
		st.Info(os.Stdout, "Autonomous Sentinel Mode: OFF (Supervised)")
	}
	return nil
}

func runAIMode(cfgPath string, args []string) error {
	mode, helped, err := parseAIModeArgs(args)
	if helped || err != nil {
		return err
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	st := cli.NewStyler(os.Stdout)
	st.Header(os.Stdout, "ai coverage mode")
	if cfg.Role == core.RoleNode {
		st.Info(os.Stdout, "node role has no local web API; change AI mode via /mode on Telegram or on the hub")
		return nil
	}

	baseURL, dialAddr, client := localWebAPIClient(cfg, 5*time.Second)
	endpoint := baseURL + "/api/ai-mode"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var req *http.Request
	if mode == "status" {
		// #nosec G704 -- CLI targets locally configured vigil daemon API
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	} else {
		payload, _ := json.Marshal(map[string]any{"ai_mode": mode})
		// #nosec G704 -- CLI targets locally configured vigil daemon API
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		return err
	}
	if tok := resolveLocalWebToken(cfg); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// #nosec G704 -- CLI targets locally configured vigil daemon API
	resp, err := client.Do(req)
	if err != nil {
		if mode == "status" {
			st.Info(os.Stdout, "daemon not reachable at %s; config provider.ai_mode = %s", dialAddr, cfg.Provider.EffectiveAIMode())
			return nil
		}
		return fmt.Errorf("vigil daemon not reachable at %s: %w", dialAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("%s returned %d: %s", endpoint, resp.StatusCode, msg)
	}

	var result struct {
		AIMode string `json:"ai_mode"`
	}
	_ = json.Unmarshal(body, &result)
	applied := result.AIMode
	if applied == "" {
		applied = cfg.Provider.EffectiveAIMode()
	}
	if mode == "status" {
		st.Info(os.Stdout, "AI coverage mode: %s", applied)
	} else {
		st.OK(os.Stdout, "AI coverage mode set to: %s", applied)
	}
	return nil
}

var (
	undoPrimaryTimeout  = 5 * time.Second
	undoFallbackTimeout = 25 * time.Second
	undoBuildSubsystems = app.BuildSubsystems
)

func runUndo(cfgPath string, args []string) error {
	if len(args) > 0 && isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil undo <actionID>")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Revert a journaled remediation action (falls back to local disk journal if the database is unreachable).")
		return nil
	}
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("usage: vigil undo <actionID>")
	}
	actionID := strings.TrimSpace(args[0])
	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	dbCtx, dbCancel := context.WithTimeout(context.Background(), undoPrimaryTimeout)
	sub, err := undoBuildSubsystems(dbCtx, cfg, cfgPath, true)
	dbCancel()

	opCtx, opCancel := context.WithTimeout(context.Background(), undoFallbackTimeout)
	defer opCancel()

	if err != nil {
		slog.Warn("undo: database unavailable; falling back to local disk journal", "action_id", actionID, "err", err)
		stErr := cli.NewStyler(os.Stderr)
		stErr.Warn(os.Stderr, "database unreachable; falling back to local disk journal (%v)", err)
		sub, err = undoBuildSubsystems(opCtx, cfg, cfgPath, false)
		if err != nil {
			return err
		}
	}
	defer sub.Close()

	rec, err := sub.Journal.UndoAction(opCtx, actionID)
	if err != nil {
		return fmt.Errorf("undo %s: %w", actionID, err)
	}
	st.OK(os.Stdout, "reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target)
	return nil
}

func parseDeadmanRevertArgs(defaultCfgPath string, args []string, out io.Writer) (cfgPath, dataDir, actionID string, helped bool, err error) {
	cfgPath = defaultCfgPath
	fs := flag.NewFlagSet("vigil deadman-revert", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&cfgPath, "config", defaultCfgPath, "Local config file path")
	fs.StringVar(&cfgPath, "c", defaultCfgPath, "Local config file path (shorthand)")
	fs.StringVar(&dataDir, "data-dir", "", "Override state directory for local journal snapshots")
	fs.Usage = func() {
		fmt.Fprintln(out, "Usage: vigil deadman-revert [--config <path>] [--data-dir <path>] <actionID>")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Execute Dead-Man's Switch auto-revert for an unconfirmed local action (invoked by systemd-run timers).")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfgPath, dataDir, "", true, nil
		}
		return cfgPath, dataDir, "", false, err
	}
	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return cfgPath, dataDir, "", false, fmt.Errorf("usage: vigil deadman-revert [--config <path>] [--data-dir <path>] <actionID>")
	}
	if fs.NArg() > 1 {
		return cfgPath, dataDir, "", false, fmt.Errorf("unexpected extra argument %q", fs.Arg(1))
	}
	return strings.TrimSpace(cfgPath), strings.TrimSpace(dataDir), strings.TrimSpace(fs.Arg(0)), false, nil
}

func runDeadmanRevert(cfgPath string, args []string) error {
	resolvedCfgPath, dataDirOverride, actionID, helped, err := parseDeadmanRevertArgs(cfgPath, args, os.Stdout)
	if err != nil {
		return err
	}
	if helped {
		return nil
	}
	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(resolvedCfgPath)
	if err != nil {
		return err
	}
	if dataDirOverride != "" {
		cfg.DataDir = dataDirOverride
	}
	defer selfConfigReadExitGrace()

	dbCtx, dbCancel := context.WithTimeout(context.Background(), undoPrimaryTimeout)
	sub, err := undoBuildSubsystems(dbCtx, cfg, resolvedCfgPath, true)
	dbCancel()

	opCtx, opCancel := context.WithTimeout(context.Background(), undoFallbackTimeout)
	defer opCancel()

	if err != nil {
		slog.Warn("deadman-revert: database unavailable; falling back to local disk journal", "action_id", actionID, "err", err)
		stErr := cli.NewStyler(os.Stderr)
		stErr.Warn(os.Stderr, "database unreachable; falling back to local disk journal (%v)", err)
		sub, err = undoBuildSubsystems(opCtx, cfg, resolvedCfgPath, false)
		if err != nil {
			return err
		}
	}
	defer sub.Close()

	rec, err := sub.Journal.DeadmanRevertAction(opCtx, actionID)
	if err != nil {
		return fmt.Errorf("deadman-revert %s: %w", actionID, err)
	}
	st.OK(os.Stdout, "auto-reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target)
	return nil
}

var tokenFanotifyGrace = 150 * time.Millisecond

// selfConfigReadExitGrace holds short-lived root CLI commands briefly after reading
// config/token files so async fanotify self-binary verification can inspect /proc/<pid>/exe
// before process teardown triggers PID 0 MAYDAY fallback.
func selfConfigReadExitGrace() {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 && tokenFanotifyGrace > 0 {
		time.Sleep(tokenFanotifyGrace)
	}
}

func runToken(cfgPath string) error {
	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if !exists {
		return fmt.Errorf("config not found at %s (run 'vigil setup' first)", cfgPath)
	}
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("node role does not run a Web UI (run 'sudo vigil token' on your hub or solo host)")
	}
	tok := resolveLocalWebToken(cfg)
	if tok == "" {
		return fmt.Errorf("web.auth_token is unset in %s and no active ephemeral session token was found; run 'vigil setup' or set web.auth_token", cfgPath)
	}
	listen := strings.TrimSpace(cfg.Web.Listen)
	if listen == "" {
		listen = "127.0.0.1:9090"
	}
	scheme := "http"
	if strings.TrimSpace(cfg.Web.TLSCertPath) != "" {
		scheme = "https"
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		port = "9090"
	}
	fmt.Fprintf(os.Stdout, "Web UI URL:  %s://%s\n", scheme, listen)
	fmt.Fprintf(os.Stdout, "Access Token: %s\n", tok)
	fmt.Fprintf(os.Stdout, "SSH Tunnel:  ssh -L %s:127.0.0.1:%s <user>@<server-ip>\n", port, port)
	_ = os.Stdout.Sync()
	return nil
}
