package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"vigil/internal/agent"
	"vigil/internal/app"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/telegram"
)

type statusStore interface {
	CountIncidentsByStatus(ctx context.Context) (map[string]int, error)
	GetDailySpend(ctx context.Context, date string) (*core.DailySpend, error)
	Close() error
}

var statusStoreOpenFn = func(ctx context.Context, dsn string) (statusStore, error) {
	return store.Open(ctx, dsn, 2)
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

func isHelpFlag(arg string) bool {
	switch strings.TrimSpace(arg) {
	case "-h", "--help", "-help":
		return true
	default:
		return false
	}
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
	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}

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
	// Best-effort read of open incidents and today's LLM spend from PostgreSQL for solo/hub roles.
	if cfg.Role != core.RoleNode {
		stCtx, stCancel := context.WithTimeout(ctx, 3*time.Second)
		if pgStore, oErr := statusStoreOpenFn(stCtx, cfg.Database.EffectiveDSN()); oErr == nil {
			if counts, cErr := pgStore.CountIncidentsByStatus(stCtx); cErr == nil {
				n := counts[core.IncidentStatusOpen] + counts[core.IncidentStatusResolving]
				openIncidents = &n
			}
			today := time.Now().UTC().Format("2006-01-02")
			if spend, sErr := pgStore.GetDailySpend(stCtx, today); sErr == nil && spend != nil {
				dailySpend = spend
			}
			_ = pgStore.Close()
		}
		stCancel()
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

	st.header(os.Stdout, fmt.Sprintf("status  role=%s  node=%s", cfg.Role, cfg.NodeName))

	// Survival summary.
	st.section(os.Stdout, "Survival")
	statusColor := st.green(strings.ToUpper(string(m.Status)))
	if m.Status == core.SurvivalPressure {
		statusColor = st.yellow(strings.ToUpper(string(m.Status)))
	} else if m.Status == core.SurvivalCritical {
		statusColor = st.red(strings.ToUpper(string(m.Status)))
	}

	tw := newTable(os.Stdout)
	fmt.Fprintf(tw, "  Health\t%s\n", statusColor)
	fmt.Fprintf(tw, "  PSI (10s)\tcpu=%.2f%%  mem=%.2f%%  io=%.2f%%\n", m.PSI.CPU.SomeAvg10, m.PSI.Mem.SomeAvg10, m.PSI.IO.SomeAvg10)
	fmt.Fprintf(tw, "  Load / CPU\t%.2f %.2f %.2f (%d cores)  cpu=%.1f%%  iowait=%.1f%%  steal=%.1f%%\n",
		m.Load1, m.Load5, m.Load15, m.NProc, m.CPUPct, m.IOWaitPct, m.StealPct)
	memNote := ""
	if m.MemLeakMBPerMin > 0.1 {
		memNote = fmt.Sprintf("  trend=+%.1fMB/min", m.MemLeakMBPerMin)
	}
	fmt.Fprintf(tw, "  Memory\t%s avail / %s total%s\n", humanBytes(m.MemAvailBytes), humanBytes(m.MemTotalBytes), memNote)
	fmt.Fprintf(tw, "  Disk /\t%.1f%% used (%s free)  inodes=%.1f%%\n", m.DiskPct, humanBytes(m.DiskFreeBytes), m.InodesPct)
	if m.ConntrackMax > 0 {
		fmt.Fprintf(tw, "  Conntrack\t%d / %d\n", m.ConntrackCount, m.ConntrackMax)
	}
	_ = tw.Flush()

	if len(m.TopMem) > 0 || len(m.TopCPU) > 0 {
		st.section(os.Stdout, "Top Offenders")
		tw = newTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", st.dim("PID"), st.dim("NAME"), st.dim("CPU%"), st.dim("RSS"))
		shown := map[int]struct{}{}
		for _, p := range append(m.TopCPU, m.TopMem...) {
			if _, ok := shown[p.PID]; ok || len(shown) >= 5 {
				continue
			}
			shown[p.PID] = struct{}{}
			fmt.Fprintf(tw, "  %d\t%s\t%.1f\t%s\n", p.PID, truncate(p.Name, 24), p.CPUPct, humanBytes(p.RSSBytes))
		}
		_ = tw.Flush()
	}

	// Exposed ports.
	st.section(os.Stdout, fmt.Sprintf("Listening Ports (%d)", len(ports)))
	if len(ports) == 0 {
		fmt.Fprintf(os.Stdout, "  %s\n", st.dim("none detected"))
	} else {
		tw = newTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", st.dim("ADDR"), st.dim("SCOPE"), st.dim("PID"), st.dim("PROCESS"), st.dim("FLAGS"))
		for _, p := range ports {
			scope := "local"
			if p.Public {
				scope = st.yellow("public")
			}
			flags := strings.Join(p.Warnings, ",")
			if p.OpenProxy {
				flags = st.red("OPEN_PROXY")
			} else if p.LoopbackSSRF {
				flags = st.red("SSRF")
			}
			fmt.Fprintf(tw, "  %s:%d\t%s\t%d\t%s\t%s\n", p.LocalAddr, p.Port, scope, p.PID, truncate(p.ProcessName, 20), flags)
		}
		_ = tw.Flush()
	}

	// Services.
	st.section(os.Stdout, fmt.Sprintf("Services (%d)", len(svcs)))
	if len(svcs) == 0 {
		fmt.Fprintf(os.Stdout, "  %s\n", st.dim("none detected"))
	} else {
		tw = newTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", st.dim("KIND"), st.dim("NAME"), st.dim("STATE"), st.dim("FLAGS"))
		limit := len(svcs)
		if limit > 15 {
			limit = 15
		}
		for _, s := range svcs[:limit] {
			state := s.State
			if s.Active && s.Healthy {
				state = st.green(state)
			} else if !s.Active {
				state = st.yellow(state)
			}
			var fl []string
			if s.Privileged {
				fl = append(fl, "privileged")
			}
			if s.DockerSockMounted {
				fl = append(fl, "docker.sock")
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", s.Kind, truncate(s.Name, 32), state, strings.Join(fl, ","))
		}
		_ = tw.Flush()
	}

	if openIncidents != nil {
		st.section(os.Stdout, "Incidents")
		if *openIncidents > 0 {
			fmt.Fprintf(os.Stdout, "  Open incidents\t%s\n", st.yellow(fmt.Sprintf("%d", *openIncidents)))
		} else {
			fmt.Fprintf(os.Stdout, "  Open incidents\t%s\n", st.green("0"))
		}
	}

	if dailySpend != nil {
		st.section(os.Stdout, "LLM Spend (UTC Today)")
		fmt.Fprintf(os.Stdout, "  $%.4f / $%.2f  (%d calls, %d in, %d out, %d cached)\n",
			dailySpend.TotalUSD, cfg.Provider.DailyBudgetUSD, dailySpend.Calls, dailySpend.TokensIn, dailySpend.TokensOut, dailySpend.CachedTokens)
	}

	return nil
}

func runScan(cfgPath string) error {
	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	st.header(os.Stdout, fmt.Sprintf("scan  node=%s", cfg.NodeName))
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
	for _, c := range cols {
		sigs, cErr := c.Collect(ctx)
		if cErr != nil {
			st.warn(os.Stdout, "%s collector error: %v", c.Name(), cErr)
			continue
		}
		all = append(all, sigs...)
	}

	if len(all) == 0 {
		st.ok(os.Stdout, "clean — zero findings across exposure, services, intrusion, survival, ddos/logs, and vulns")
		return nil
	}

	tw := newTable(os.Stdout)
	fmt.Fprintf(tw, "  %s\t%s\t%s\n", st.dim("SEVERITY"), st.dim("SOURCE"), st.dim("FINDING"))
	for _, sig := range all {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", severityBadge(st, string(sig.Severity)), sig.Source, truncate(sig.Title, 72))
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
	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	st.header(os.Stdout, fmt.Sprintf("hunt  node=%s", cfg.NodeName))

	if !hasConfiguredLLM(cfg.Provider) {
		st.warn(os.Stdout, "no LLM API key configured — running deterministic deep security summary")
		st.info(os.Stdout, "configure with: vigil setup --provider openrouter --api-key <key>")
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
	st.info(os.Stdout, "running AI threat hunt via %s (%s)...", cfg.Provider.Preset, cfg.Provider.Model)

	inc, err := engine.RunThreatHunt(ctx, cfg.NodeName)
	if err != nil {
		return fmt.Errorf("threat hunt failed: %w", err)
	}
	if inc == nil {
		st.ok(os.Stdout, "threat hunt finished — no suspicious activity reported")
		return nil
	}

	fmt.Fprintf(os.Stdout, "\n  %s  %s\n", severityBadge(st, string(inc.Severity)), st.bold(inc.Title))
	if inc.Verdict != "" {
		fmt.Fprintf(os.Stdout, "  verdict: %s  action: %s\n", inc.Verdict, inc.RecommendedAction)
	}
	if inc.Summary != "" {
		fmt.Fprintf(os.Stdout, "\n  %s\n", inc.Summary)
	}
	return nil
}

func runVulns(cfgPath string) error {
	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	st.header(os.Stdout, fmt.Sprintf("vulns  node=%s", cfg.NodeName))
	exposure := collector.NewExposureCollector(cfg.NodeName, 30*time.Second)
	_, _ = exposure.Collect(ctx)
	ports := exposure.LatestPorts()

	vulns := collector.NewVulnsCollector(cfg.NodeName, 6*time.Hour, filepath.Join(cfg.DataDir, "vulns-cache.json"))
	vulns.SetPortsProvider(exposure.LatestPorts)
	pkgs := vulns.CollectInventory(ctx)
	st.info(os.Stdout, "inventoried %d package(s)/module(s); querying OSV.dev + CISA KEV...", len(pkgs))

	_, cErr := vulns.Collect(ctx)
	if cErr != nil {
		st.warn(os.Stdout, "vuln check warning: %v", cErr)
	}
	findings := vulns.LatestVulns()
	if len(findings) == 0 {
		st.ok(os.Stdout, "no known vulnerabilities matched")
	} else {
		tw := newTable(os.Stdout)
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			st.dim("CVE"), st.dim("CVSS"), st.dim("KEV"), st.dim("SCOPE"), st.dim("PACKAGE"), st.dim("PATCH"))
		for _, f := range findings {
			kev := st.dim("-")
			if f.KEV {
				kev = st.red("KEV")
			}
			scope := "local"
			if f.Exposed {
				scope = st.red("exposed")
			}
			patch := f.PatchVersion
			if patch == "" {
				patch = st.dim("none")
			}
			fmt.Fprintf(tw, "  %s\t%.1f\t%s\t%s\t%s@%s\t%s\n",
				f.CVE, f.CVSS, kev, scope, f.Pkg, f.Version, patch)
		}
		_ = tw.Flush()

		if cfg.Role != core.RoleNode {
			dbCtx, dbCancel := context.WithTimeout(ctx, 5*time.Second)
			if pgStore, oErr := store.Open(dbCtx, cfg.Database.EffectiveDSN(), 2); oErr == nil {
				saved := 0
				for i := range findings {
					f := findings[i]
					if err := pgStore.UpsertVuln(dbCtx, &f); err == nil {
						saved++
					}
				}
				_ = pgStore.Close()
				st.ok(os.Stdout, "persisted %d finding(s) to PostgreSQL", saved)
			} else {
				st.warn(os.Stdout, "PostgreSQL unavailable — findings not persisted (%s)", cfg.Database.RedactedDSN())
			}
			dbCancel()
		}
	}

	// Highlight older binaries bound to public ports.
	var aged []core.PortExposure
	for _, p := range ports {
		if p.Public && p.BinaryAgeDays >= 90 {
			aged = append(aged, p)
		}
	}
	if len(aged) > 0 {
		st.section(os.Stdout, "Aged Exposed Binaries (>=90d)")
		for _, p := range aged {
			fmt.Fprintf(os.Stdout, "  %s :%d %s (%.0f days old)\n", st.yellow(glyphWarn), p.Port, p.ProcessName, p.BinaryAgeDays)
		}
	}
	return nil
}

func runDoctor(cfgPath string) error {
	st := newStyler(os.Stdout)
	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}

	st.header(os.Stdout, fmt.Sprintf("doctor  %s/%s  %s", runtime.GOOS, runtime.GOARCH, runtime.Version()))

	// Kernel interfaces.
	st.section(os.Stdout, "Host Capabilities")
	checkFile := func(path, label string) {
		if _, sErr := os.Stat(path); sErr == nil {
			st.ok(os.Stdout, "%s (%s)", label, path)
		} else {
			st.warn(os.Stdout, "%s missing (%s)", label, path)
		}
	}
	checkFile("/proc/pressure/cpu", "PSI CPU pressure")
	checkFile("/proc/pressure/memory", "PSI Memory pressure")
	checkFile("/proc/pressure/io", "PSI IO pressure")
	if fErr := probeFanotify(); fErr == nil {
		st.ok(os.Stdout, "fanotify available (canary watcher with kernel PID attribution)")
	} else {
		st.warn(os.Stdout, "fanotify unavailable (%v) — canary watcher will fall back to inotify", fErr)
		if fd, iErr := syscall.InotifyInit1(syscall.IN_CLOEXEC); iErr == nil {
			_ = syscall.Close(fd)
			st.ok(os.Stdout, "inotify fallback available (canary watcher)")
		} else {
			st.warn(os.Stdout, "inotify fallback unavailable: %v", iErr)
		}
	}

	// Config & permissions.
	st.section(os.Stdout, "Config & Keys")
	if exists {
		cleanCfg := filepath.Clean(cfgPath)
		// #nosec G703 -- operator-supplied local CLI config path
		fi, sErr := os.Stat(cleanCfg)
		if sErr == nil {
			mode := fi.Mode().Perm()
			if mode == 0o600 {
				st.ok(os.Stdout, "config %s (mode %04o)", cfgPath, mode)
			} else {
				st.warn(os.Stdout, "config %s permissions %04o (recommend 0600)", cfgPath, mode)
			}
		}
	} else {
		st.warn(os.Stdout, "config %s not found (run 'vigil setup')", cfgPath)
	}
	if n := len(cfg.Security.OwnerSSHFingerprints); n > 0 {
		st.ok(os.Stdout, "owner SSH fingerprints configured: %d", n)
	} else {
		st.warn(os.Stdout, "no owner SSH fingerprints configured")
	}

	// Optional CLI integrations.
	st.section(os.Stdout, "CLI Wrappers")
	for _, bin := range []string{"systemctl", "docker", "ufw", "nft", "cscli", "osqueryi", "lynis"} {
		if p, lErr := exec.LookPath(bin); lErr == nil {
			st.ok(os.Stdout, "%-10s %s", bin, st.dim(p))
		} else {
			st.info(os.Stdout, "%-10s %s", bin, st.dim("not installed (optional)"))
		}
	}

	// Integrations connectivity.
	st.section(os.Stdout, "Connectivity")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	failures := 0
	if cfg.Role == core.RoleNode {
		st.info(os.Stdout, "PostgreSQL not required for node role")

		// Check 1: hub.url configured & parseable.
		hubURL := strings.TrimSpace(cfg.Hub.URL)
		var hubTCPAddr string
		if hubURL == "" {
			failures++
			st.fail(os.Stdout, "hub.url is not configured (run 'vigil setup --join <hub-url>')")
		} else if u, uErr := url.Parse(hubURL); uErr != nil || strings.TrimSpace(u.Hostname()) == "" {
			failures++
			st.fail(os.Stdout, "hub.url %q is invalid", hubURL)
		} else {
			st.ok(os.Stdout, "hub.url configured (%s)", hubURL)
			port := u.Port()
			if port == "" {
				switch strings.ToLower(u.Scheme) {
				case "ws", "http":
					port = "80"
				default:
					port = "443"
				}
			}
			hubTCPAddr = net.JoinHostPort(u.Hostname(), port)
		}

		// Check 2: Ed25519 node key present with strict 0600/0400 permissions.
		keyPath := filepath.Clean(app.NodeKeyPath(cfg))
		// #nosec G703 -- local node key path derived from operator config
		if kfi, kErr := os.Stat(keyPath); kErr != nil || kfi.IsDir() || kfi.Size() == 0 {
			failures++
			st.fail(os.Stdout, "node Ed25519 key missing or empty at %s", keyPath)
		} else {
			mode := kfi.Mode().Perm()
			if mode == 0o600 || mode == 0o400 {
				st.ok(os.Stdout, "node Ed25519 key %s (mode %04o)", keyPath, mode)
			} else {
				failures++
				st.fail(os.Stdout, "node Ed25519 key %s permissions %04o (expected 0600 or 0400)", keyPath, mode)
			}
		}

		// Check 3: Hub endpoint TCP reachability.
		if hubTCPAddr != "" {
			dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
			conn, dErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, "tcp", hubTCPAddr)
			dialCancel()
			if dErr != nil {
				failures++
				st.fail(os.Stdout, "hub endpoint %s unreachable: %v", hubTCPAddr, dErr)
			} else {
				_ = conn.Close()
				st.ok(os.Stdout, "hub endpoint %s reachable (TCP)", hubTCPAddr)
			}
		}
	} else {
		redacted := cfg.Database.RedactedDSN()
		if pgStore, pErr := store.Open(ctx, cfg.Database.EffectiveDSN(), 2); pErr != nil {
			failures++
			st.fail(os.Stdout, "PostgreSQL (%s): %v", redacted, pErr)
			fmt.Fprintf(os.Stdout, "  %s start with: docker run -d --name vigil-postgres --restart unless-stopped -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD='<password>' -e POSTGRES_DB=vigil -p 127.0.0.1:5432:5432 -v vigil-pgdata:/var/lib/postgresql/data postgres:16-alpine  (or pass --db-url)\n", glyphArrow)
		} else {
			if pingErr := pgStore.Ping(ctx); pingErr != nil {
				failures++
				st.fail(os.Stdout, "PostgreSQL ping (%s): %v", redacted, pingErr)
			} else {
				st.ok(os.Stdout, "PostgreSQL reachable (%s)", redacted)
			}
			_ = pgStore.Close()
		}
	}

	if hasConfiguredLLM(cfg.Provider) {
		router := llm.NewRouter(cfg.Provider, nil)
		if lErr := router.TestConnection(ctx); lErr != nil {
			failures++
			st.fail(os.Stdout, "LLM (%s / %s): %v", cfg.Provider.Preset, cfg.Provider.Model, lErr)
		} else {
			st.ok(os.Stdout, "LLM (%s / %s) reachable", cfg.Provider.Preset, cfg.Provider.Model)
		}
	} else {
		st.info(os.Stdout, "LLM API key not set (deterministic mode)")
	}

	if strings.TrimSpace(cfg.Telegram.BotToken) != "" {
		tc := telegram.NewClient(cfg.Telegram.BotToken)
		if me, tErr := tc.GetMe(ctx); tErr != nil {
			failures++
			st.fail(os.Stdout, "Telegram bot: %v", tErr)
		} else {
			st.ok(os.Stdout, "Telegram bot @%s reachable", me.Username)
		}
	} else {
		st.info(os.Stdout, "Telegram bot token not set")
	}

	// Memory/disk check.
	st.section(os.Stdout, "Resources")
	var fsStat syscall.Statfs_t
	target := filepath.Clean(cfg.DataDir)
	// #nosec G703 -- local data directory from operator config
	if _, sErr := os.Stat(target); sErr != nil {
		target = "/"
	}
	if sErr := syscall.Statfs(target, &fsStat); sErr == nil && fsStat.Bsize > 0 {
		freeBytes := fsStat.Bavail * uint64(fsStat.Bsize)
		st.ok(os.Stdout, "disk free on %s: %s", target, humanBytes(freeBytes))
	}
	if failures > 0 {
		return fmt.Errorf("doctor found %d failing check(s)", failures)
	}
	return nil
}

func fanotifyInitSyscallNR() (uintptr, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 300, true
	case "arm64":
		return 262, true
	case "386":
		return 338, true
	case "arm":
		return 367, true
	default:
		return 0, false
	}
}

// probeFanotify tests whether the running kernel and privileges permit Linux
// fanotify_init(FAN_CLOEXEC|FAN_NONBLOCK, O_RDONLY) for canary PID attribution.
func probeFanotify() error {
	nr, ok := fanotifyInitSyscallNR()
	if !ok {
		return syscall.ENOSYS
	}
	const (
		fanCloexec  = 0x00000001
		fanNonblock = 0x00000002
	)
	fd, _, errno := syscall.Syscall(nr, fanCloexec|fanNonblock, syscall.O_RDONLY, 0)
	if errno != 0 {
		return errno
	}
	_ = syscall.Close(int(fd))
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

// localWebAPIClient returns the base URL, dial address, and HTTP client for talking to
// the local vigil daemon web API, automatically using HTTPS when web.tls_cert_path is set.
func localWebAPIClient(cfg *config.Config, timeout time.Duration) (baseURL, dialAddr string, client *http.Client) {
	dialAddr = localDialAddr(cfg.Web.Listen)
	certPath := strings.TrimSpace(cfg.Web.TLSCertPath)
	if certPath == "" {
		return "http://" + dialAddr, dialAddr, &http.Client{Timeout: timeout}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	var pinnedLeaf []byte
	// #nosec G703 -- operator-configured local TLS certificate path
	if rawPEM, err := os.ReadFile(filepath.Clean(certPath)); err == nil {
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
	}

	if len(pinnedLeaf) > 0 {
		// Pin directly to the configured local TLS leaf certificate so domain certs
		// (e.g. Let's Encrypt for vigil.example.com) validate cleanly over 127.0.0.1.
		// #nosec G402 -- peer leaf certificate is verified byte-for-byte via VerifyConnection
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.SessionTicketsDisabled = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pinnedLeaf) {
				return fmt.Errorf("local daemon TLS certificate does not match %s", certPath)
			}
			return nil
		}
	} else if isLoopbackDialAddr(dialAddr) {
		// #nosec G402 -- loopback-only CLI connection when root-owned cert file is unreadable
		tlsCfg.InsecureSkipVerify = true
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	return "https://" + dialAddr, dialAddr, &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

func runWork(cfgPath string, args []string) error {
	if len(args) > 0 && isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil work [duration]")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Open a quiet deploy/maintenance window (default 30m; critical/canary/tamper alerts are never muted).")
		return nil
	}
	st := newStyler(os.Stdout)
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

	st.header(os.Stdout, fmt.Sprintf("work window  %s", dur))
	if cfg.Role == core.RoleNode {
		st.info(os.Stdout, "node role has no local web API; trigger /work %s from Telegram on the hub", dur)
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
	if tok := strings.TrimSpace(cfg.Web.AuthToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// #nosec G704 -- CLI targets locally configured vigil daemon API
	resp, err := client.Do(req)
	if err != nil {
		st.info(os.Stdout, "vigil daemon not reachable at %s — work window not activated", dialAddr)
		fmt.Fprintf(os.Stdout, "  %s start daemon: vigil start -c %s\n", glyphArrow, cfgPath)
		fmt.Fprintf(os.Stdout, "  %s or via Telegram: /work %s\n", glyphArrow, dur)
		fmt.Fprintf(os.Stdout, "  %s note: critical, canary, and tamper alerts are never muted.\n", glyphArrow)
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
	st.ok(os.Stdout, "work window active for %dm (until %s UTC)", minutes, untilText)
	if result.Phase != "" {
		st.info(os.Stdout, "phase: %s (critical, canary, and tamper alerts are never muted)", result.Phase)
	}
	return nil
}

var (
	undoPrimaryTimeout   = 5 * time.Second
	undoFallbackTimeout  = 25 * time.Second
	undoBuildSubsystems  = app.BuildSubsystems
	rePinPrimaryTimeout  = 5 * time.Second
	rePinFallbackTimeout = 25 * time.Second
)

func runUndo(cfgPath string, args []string) error {
	if len(args) > 0 && isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil undo <actionID>")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Revert a journaled remediation action (falls back to local disk journal if PostgreSQL is unreachable).")
		return nil
	}
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("usage: vigil undo <actionID>")
	}
	actionID := strings.TrimSpace(args[0])
	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}

	dbCtx, dbCancel := context.WithTimeout(context.Background(), undoPrimaryTimeout)
	sub, err := undoBuildSubsystems(dbCtx, cfg, cfgPath, true)
	dbCancel()

	opCtx, opCancel := context.WithTimeout(context.Background(), undoFallbackTimeout)
	defer opCancel()

	if err != nil {
		slog.Warn("undo: database unavailable; falling back to local disk journal", "action_id", actionID, "err", err)
		stErr := newStyler(os.Stderr)
		stErr.warn(os.Stderr, "database unreachable; falling back to local disk journal (%v)", err)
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
	st.ok(os.Stdout, "reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target)
	return nil
}

var (
	migrateOpenFn = func(ctx context.Context, dsn string) (interface{ Close() error }, error) {
		return store.Open(ctx, dsn, 2)
	}
	nodeHealthcheckProcRoot = "/proc"
)

func runMigrate(cfgPath string, args []string) error {
	timeout := 5 * time.Minute
	dbURLOverride := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil migrate [--db-url <dsn>] [--timeout 5m]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Run PostgreSQL schema migrations under advisory lock and print the schema version.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --db-url, --dsn <dsn>   Override PostgreSQL connection URL/DSN")
			fmt.Fprintln(os.Stdout, "  --timeout <duration>    Migration timeout (default 5m)")
			return nil
		case (a == "--db-url" || a == "--dsn") && i+1 < len(args):
			dbURLOverride = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--db-url="):
			dbURLOverride = strings.TrimSpace(strings.TrimPrefix(a, "--db-url="))
		case strings.HasPrefix(a, "--dsn="):
			dbURLOverride = strings.TrimSpace(strings.TrimPrefix(a, "--dsn="))
		case a == "--db-url" || a == "--dsn":
			return fmt.Errorf("%s requires a PostgreSQL DSN value", a)
		case a == "--timeout" && i+1 < len(args):
			d, err := time.ParseDuration(strings.TrimSpace(args[i+1]))
			if err != nil || d <= 0 {
				return fmt.Errorf("invalid --timeout %q", args[i+1])
			}
			timeout = d
			i++
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimSpace(strings.TrimPrefix(a, "--timeout="))
			d, err := time.ParseDuration(raw)
			if err != nil || d <= 0 {
				return fmt.Errorf("invalid --timeout %q", raw)
			}
			timeout = d
		case a == "--timeout":
			return fmt.Errorf("--timeout requires a duration value")
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil migrate [--db-url <dsn>] [--timeout 5m])", a)
		}
	}

	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if dbURLOverride != "" {
		cfg.Database.DSN = dbURLOverride
	} else if cfg.Role == core.RoleNode {
		return fmt.Errorf("role=node does not use PostgreSQL (pass --db-url explicitly to migrate a database)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	pgStore, err := migrateOpenFn(ctx, cfg.Database.EffectiveDSN())
	if err != nil {
		return fmt.Errorf("migrate postgres (%s): %w", cfg.Database.RedactedDSN(), err)
	}
	_ = pgStore.Close()

	ver := store.LatestSchemaVersion()
	st.ok(os.Stdout, "PostgreSQL schema up to date (version=%d, dsn=%s)", ver, cfg.Database.RedactedDSN())
	return nil
}

func runHealthcheck(cfgPath string, args []string) error {
	timeout := 4 * time.Second
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil healthcheck [--timeout 4s]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Run a role-aware liveness probe (API+DB for solo/hub; daemon+key for node).")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --timeout <duration>    Probe timeout (default 4s)")
			return nil
		case a == "--timeout" && i+1 < len(args):
			d, err := time.ParseDuration(strings.TrimSpace(args[i+1]))
			if err != nil || d <= 0 {
				return fmt.Errorf("invalid --timeout %q", args[i+1])
			}
			timeout = d
			i++
		case strings.HasPrefix(a, "--timeout="):
			raw := strings.TrimSpace(strings.TrimPrefix(a, "--timeout="))
			d, err := time.ParseDuration(raw)
			if err != nil || d <= 0 {
				return fmt.Errorf("invalid --timeout %q", raw)
			}
			timeout = d
		case a == "--timeout":
			return fmt.Errorf("--timeout requires a duration value")
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil healthcheck [--timeout 4s])", a)
		}
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if cfg.Role == core.RoleNode {
		return runNodeHealthcheck(cfg)
	}

	baseURL, dialAddr, client := localWebAPIClient(cfg, timeout)
	probe := func(targetURL string, c *http.Client) (int, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		// #nosec G704 -- CLI healthcheck probes locally configured vigil daemon API
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			return 0, reqErr
		}
		// #nosec G704 -- CLI healthcheck probes locally configured vigil daemon API
		resp, doErr := c.Do(req)
		if doErr != nil {
			return 0, doErr
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil
	}

	endpoint := baseURL + "/api/health"
	status, err := probe(endpoint, client)
	// When no local TLS cert path is configured in YAML (e.g. distroless container without mounted config),
	// retry over loopback HTTPS if plain HTTP fails or hits an HTTPS-only listener (HTTP 400).
	if (err != nil || status == http.StatusBadRequest) && strings.TrimSpace(cfg.Web.TLSCertPath) == "" && isLoopbackDialAddr(dialAddr) {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		// #nosec G402 -- loopback-only healthcheck fallback when TLS cert path is unavailable
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}
		httpsClient := &http.Client{Timeout: timeout, Transport: tr}
		httpsEndpoint := "https://" + dialAddr + "/api/health"
		if hStatus, hErr := probe(httpsEndpoint, httpsClient); hErr == nil && hStatus == http.StatusOK {
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("healthcheck %s failed: %w", endpoint, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("healthcheck %s returned HTTP %d", endpoint, status)
	}
	return nil
}

func runNodeHealthcheck(cfg *config.Config) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("node healthcheck invalid config: %w", err)
	}
	if strings.TrimSpace(cfg.Hub.URL) == "" {
		return fmt.Errorf("node healthcheck: hub.url is empty")
	}
	keyPath := app.NodeKeyPath(cfg)
	// #nosec G703 -- local node key path derived from operator config
	fi, err := os.Stat(keyPath)
	if err != nil {
		return fmt.Errorf("node healthcheck: node key missing at %s: %w", keyPath, err)
	}
	if fi.IsDir() || fi.Size() == 0 {
		return fmt.Errorf("node healthcheck: node key at %s is empty or invalid", keyPath)
	}
	if !hasLiveVigilDaemon(nodeHealthcheckProcRoot, os.Getpid()) {
		return fmt.Errorf("node healthcheck: no running vigil start daemon found in %s", nodeHealthcheckProcRoot)
	}
	return nil
}

func hasLiveVigilDaemon(procRoot string, selfPID int) bool {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return false
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		name := ent.Name()
		pid := 0
		validNum := len(name) > 0
		for i := 0; i < len(name); i++ {
			if name[i] < '0' || name[i] > '9' {
				validNum = false
				break
			}
			pid = pid*10 + int(name[i]-'0')
		}
		if !validNum || pid <= 0 || pid == selfPID {
			continue
		}
		rawCmd, err := os.ReadFile(filepath.Join(procRoot, name, "cmdline"))
		if err != nil || len(rawCmd) == 0 {
			continue
		}
		parts := bytes.Split(rawCmd, []byte{0})
		var argv []string
		for _, p := range parts {
			if len(p) > 0 {
				argv = append(argv, string(p))
			}
		}
		if len(argv) < 2 {
			continue
		}
		binBase := filepath.Base(argv[0])
		if binBase != "vigil" && !strings.HasPrefix(binBase, "vigil-") {
			continue
		}
		hasStart := false
		for _, arg := range argv[1:] {
			if arg == "start" {
				hasStart = true
				break
			}
		}
		if !hasStart {
			continue
		}
		// Exclude zombie processes if stat is present.
		if statData, sErr := os.ReadFile(filepath.Join(procRoot, name, "stat")); sErr == nil {
			if idx := bytes.LastIndexByte(statData, ')'); idx >= 0 && idx+2 < len(statData) {
				state := statData[idx+2]
				if state == 'Z' || state == 'X' {
					continue
				}
			}
		}
		return true
	}
	return false
}

func runNodes(cfgPath string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vigil nodes <re-pin|set-cloud> <args>")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	if isHelpFlag(sub) || sub == "help" {
		fmt.Fprintln(os.Stdout, "Usage: vigil nodes <subcommand> [args]")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Subcommands:")
		fmt.Fprintln(os.Stdout, "  re-pin <node-id> [--sha256 <hex>]                                         Authorize planned node binary upgrade")
		fmt.Fprintln(os.Stdout, "  set-cloud <node-id> --provider <hetzner|proxmox|webhook> --instance <id>  Bind Layer-4 cloud kill-switch target (or --clear)")
		return nil
	}
	switch sub {
	case "re-pin", "repin":
		return runNodesRePin(cfgPath, args[1:])
	case "set-cloud", "setcloud":
		return runNodesSetCloud(cfgPath, args[1:])
	default:
		return fmt.Errorf("unknown nodes subcommand %q (usage: vigil nodes <re-pin|set-cloud> <args>)", args[0])
	}
}

type rePinStore interface {
	GetNode(ctx context.Context, id string) (*core.NodeInfo, error)
	UpsertNode(ctx context.Context, node *core.NodeInfo) error
	ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error)
	UpdateIncidentStatus(ctx context.Context, id, status string) error
	Close() error
}

var rePinStoreOpenFn = func(ctx context.Context, dsn string) (rePinStore, error) {
	return store.Open(ctx, dsn, 2)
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

// rePinNodeOffline updates a node's binary pin directly in PostgreSQL when the
// hub daemon is unreachable. It strictly validates 64-hex SHA-256 values,
// resolves both open and resolving binary_sha256 incidents, preserves
// NodeStatusTampered whenever any non-binary tamper incident (log_tampering or
// node_identity_tampered) is open/resolving, and fails closed on any DB error.
func rePinNodeOffline(ctx context.Context, pgStore rePinStore, nodeID, sha256Hex string) (*core.NodeInfo, int, bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, 0, false, fmt.Errorf("node_id is required")
	}
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex != "" && !isValidSHA256Hex(sha256Hex) {
		return nil, 0, false, fmt.Errorf("invalid --sha256 %q: expected 64-character hex string", sha256Hex)
	}

	node, err := pgStore.GetNode(ctx, nodeID)
	if err != nil {
		return nil, 0, false, fmt.Errorf("load node %s: %w", nodeID, err)
	}

	binFP := "binary_sha256:" + nodeID
	var binaryIncidentIDs []string
	seenInc := make(map[string]struct{})
	hasNonBinaryTamper := false

	for _, status := range []string{core.IncidentStatusOpen, core.IncidentStatusResolving} {
		incs, lErr := pgStore.ListIncidents(ctx, core.IncidentFilter{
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
			if inc.Fingerprint == binFP {
				if _, dup := seenInc[inc.ID]; !dup {
					seenInc[inc.ID] = struct{}{}
					binaryIncidentIDs = append(binaryIncidentIDs, inc.ID)
				}
			}
		}
	}

	resolved := 0
	for _, incID := range binaryIncidentIDs {
		if uErr := pgStore.UpdateIncidentStatus(ctx, incID, core.IncidentStatusResolved); uErr != nil {
			// Fail closed: keep NodeStatusTampered intact if resolving a binary tamper incident fails.
			return nil, resolved, hasNonBinaryTamper, fmt.Errorf("refusing to clear tamper status for node %s: resolve incident %s: %w", nodeID, incID, uErr)
		}
		resolved++
	}

	node.BinarySHA256 = sha256Hex
	if node.Status == core.NodeStatusTampered && !hasNonBinaryTamper {
		node.Status = core.NodeStatusOffline
	}
	node.UpdatedAt = time.Now().UTC()
	if err := pgStore.UpsertNode(ctx, node); err != nil {
		return nil, resolved, hasNonBinaryTamper, fmt.Errorf("update node %s: %w", nodeID, err)
	}
	return node, resolved, hasNonBinaryTamper, nil
}

func runNodesRePin(cfgPath string, args []string) error {
	var nodeID, sha256Hex string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil nodes re-pin <node-id> [--sha256 <hex>]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Authorize a planned node binary upgrade on the hub (clears pin if --sha256 is omitted).")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --sha256 <hex>    Expected 64-character SHA-256 hex digest of the new node binary")
			return nil
		case a == "--sha256" && i+1 < len(args):
			sha256Hex = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--sha256="):
			sha256Hex = strings.TrimSpace(strings.TrimPrefix(a, "--sha256="))
		case a == "--sha256":
			return fmt.Errorf("--sha256 requires a value")
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q (usage: vigil nodes re-pin <node-id> [--sha256 <hex>])", a)
		case nodeID == "":
			nodeID = strings.TrimSpace(a)
		default:
			return fmt.Errorf("unexpected argument %q (usage: vigil nodes re-pin <node-id> [--sha256 <hex>])", a)
		}
	}
	if nodeID == "" {
		return fmt.Errorf("usage: vigil nodes re-pin <node-id> [--sha256 <hex>]")
	}
	sha256Hex = strings.ToLower(strings.TrimSpace(sha256Hex))
	if sha256Hex != "" && !isValidSHA256Hex(sha256Hex) {
		return fmt.Errorf("invalid --sha256 %q: expected 64-character hex string", sha256Hex)
	}

	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("nodes re-pin must be run on the hub (current role=%s)", cfg.Role)
	}

	st.header(os.Stdout, fmt.Sprintf("nodes re-pin  %s", nodeID))

	baseURL, dialAddr, client := localWebAPIClient(cfg, rePinPrimaryTimeout)
	endpoint := baseURL + "/api/nodes/" + url.PathEscape(nodeID) + "/repin"
	bodyMap := map[string]any{}
	if sha256Hex != "" {
		bodyMap["binary_sha256"] = sha256Hex
	}
	payload, _ := json.Marshal(bodyMap)

	httpCtx, httpCancel := context.WithTimeout(context.Background(), rePinPrimaryTimeout)

	// #nosec G704 -- CLI targets locally configured vigil hub daemon API
	req, err := http.NewRequestWithContext(httpCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		httpCancel()
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := strings.TrimSpace(cfg.Web.AuthToken); tok != "" {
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
		var result struct {
			OK   bool          `json:"ok"`
			Node core.NodeInfo `json:"node"`
		}
		_ = json.Unmarshal(body, &result)
		if result.Node.BinarySHA256 != "" {
			st.ok(os.Stdout, "node %s re-pinned to sha256=%s (status=%s)", nodeID, result.Node.BinarySHA256, result.Node.Status)
		} else {
			st.ok(os.Stdout, "node %s binary hash cleared; next authenticated handshake/heartbeat will pin it (status=%s)", nodeID, result.Node.Status)
		}
		return nil
	}
	httpCancel()

	// Hub daemon unreachable locally — fall back to updating PostgreSQL directly with a fresh timeout.
	st.info(os.Stdout, "hub daemon not reachable at %s; updating PostgreSQL directly", dialAddr)
	fbCtx, fbCancel := context.WithTimeout(context.Background(), rePinFallbackTimeout)
	defer fbCancel()

	pgStore, pErr := rePinStoreOpenFn(fbCtx, cfg.Database.EffectiveDSN())
	if pErr != nil {
		return fmt.Errorf("hub daemon unreachable (%v) and PostgreSQL unavailable (%s): %w", reqErr, cfg.Database.RedactedDSN(), pErr)
	}
	defer func() { _ = pgStore.Close() }()

	node, resolved, keptTampered, err := rePinNodeOffline(fbCtx, pgStore, nodeID, sha256Hex)
	if err != nil {
		return err
	}

	if keptTampered && node.Status == core.NodeStatusTampered {
		st.warn(os.Stdout, "node %s remains status=tampered due to active non-binary tamper incident (log_tampering / node_identity_tampered)", nodeID)
	}
	if node.BinarySHA256 != "" {
		st.ok(os.Stdout, "node %s re-pinned in PostgreSQL to sha256=%s (status=%s, resolved %d incident(s))",
			nodeID, node.BinarySHA256, node.Status, resolved)
	} else {
		st.ok(os.Stdout, "node %s binary hash cleared in PostgreSQL (status=%s, resolved %d incident(s))",
			nodeID, node.Status, resolved)
	}
	return nil
}

type setCloudStore interface {
	SetNodeCloudBinding(ctx context.Context, nodeID, provider, instanceID string) error
	GetNode(ctx context.Context, id string) (*core.NodeInfo, error)
	Close() error
}

var (
	setCloudPrimaryTimeout  = 5 * time.Second
	setCloudFallbackTimeout = 25 * time.Second
	setCloudStoreOpenFn     = func(ctx context.Context, dsn string) (setCloudStore, error) {
		return store.Open(ctx, dsn, 2)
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
	}

	st := newStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("nodes set-cloud must be run on the hub (current role=%s)", cfg.Role)
	}

	st.header(os.Stdout, fmt.Sprintf("nodes set-cloud  %s", nodeID))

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
	if tok := strings.TrimSpace(cfg.Web.AuthToken); tok != "" {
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
			st.ok(os.Stdout, "node %s cloud binding cleared", nodeID)
		} else {
			st.ok(os.Stdout, "node %s bound to cloud provider=%s instance=%s", nodeID, provider, instanceID)
		}
		return nil
	}
	httpCancel()

	// Hub daemon unreachable locally — fall back to updating PostgreSQL directly with a fresh timeout.
	st.info(os.Stdout, "hub daemon not reachable at %s; updating PostgreSQL directly", dialAddr)
	fbCtx, fbCancel := context.WithTimeout(context.Background(), setCloudFallbackTimeout)
	defer fbCancel()

	pgStore, pErr := setCloudStoreOpenFn(fbCtx, cfg.Database.EffectiveDSN())
	if pErr != nil {
		return fmt.Errorf("hub daemon unreachable (%v) and PostgreSQL unavailable (%s): %w", reqErr, cfg.Database.RedactedDSN(), pErr)
	}
	defer func() { _ = pgStore.Close() }()

	if err := pgStore.SetNodeCloudBinding(fbCtx, nodeID, provider, instanceID); err != nil {
		return fmt.Errorf("set cloud binding for node %s: %w", nodeID, err)
	}
	if clearBinding {
		st.ok(os.Stdout, "node %s cloud binding cleared in PostgreSQL", nodeID)
	} else {
		st.ok(os.Stdout, "node %s bound in PostgreSQL to cloud provider=%s instance=%s", nodeID, provider, instanceID)
	}
	return nil
}

func runToken(cfgPath string) error {
	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("config not found at %s (run 'vigil setup' first)", cfgPath)
	}
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("node role does not run a Web UI (run 'sudo vigil token' on your hub or solo host)")
	}
	tok := strings.TrimSpace(cfg.Web.AuthToken)
	if tok == "" {
		if env := strings.TrimSpace(os.Getenv("VIGIL_WEB_TOKEN")); env != "" {
			tok = env
		}
	}
	if tok == "" && strings.TrimSpace(cfg.DataDir) != "" {
		if root, rErr := os.OpenRoot(filepath.Clean(cfg.DataDir)); rErr == nil {
			if b, readErr := root.ReadFile("ephemeral_web_token"); readErr == nil {
				tok = strings.TrimSpace(string(b))
			}
			_ = root.Close()
		}
	}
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
	return nil
}
