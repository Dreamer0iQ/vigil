//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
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

	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
	"vigil/internal/telegram"
)

func runDoctor(cfgPath string) error {
	st := cli.NewStyler(os.Stdout)
	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	st.Header(os.Stdout, fmt.Sprintf("doctor  %s/%s  %s", runtime.GOOS, runtime.GOARCH, runtime.Version()))

	// Kernel interfaces.
	st.Section(os.Stdout, "Host Capabilities")
	checkFile := func(path, label string) {
		if _, sErr := os.Stat(path); sErr == nil {
			st.OK(os.Stdout, "%s (%s)", label, path)
		} else {
			st.Warn(os.Stdout, "%s missing (%s)", label, path)
		}
	}
	checkFile("/proc/pressure/cpu", "PSI CPU pressure")
	checkFile("/proc/pressure/memory", "PSI Memory pressure")
	checkFile("/proc/pressure/io", "PSI IO pressure")
	if fErr := probeFanotify(); fErr == nil {
		st.OK(os.Stdout, "fanotify available (canary watcher with kernel PID attribution)")
	} else {
		st.Warn(os.Stdout, "fanotify unavailable (%v) — canary watcher will fall back to inotify", fErr)
		if fd, iErr := syscall.InotifyInit1(syscall.IN_CLOEXEC); iErr == nil {
			_ = syscall.Close(fd)
			st.OK(os.Stdout, "inotify fallback available (canary watcher)")
		} else {
			st.Warn(os.Stdout, "inotify fallback unavailable: %v", iErr)
		}
	}

	failures := 0

	// Config, directories, & private key permissions.
	st.Section(os.Stdout, "Config & Keys")
	checkDirPerms := func(dir, label string) {
		cleanDir := filepath.Clean(dir)
		// #nosec G703 -- local directory path from operator config
		fi, sErr := os.Stat(cleanDir)
		if sErr != nil || !fi.IsDir() {
			return
		}
		mode := fi.Mode().Perm()
		if mode&0o077 == 0 {
			st.OK(os.Stdout, "%s %s (mode %04o)", label, cleanDir, mode)
		} else {
			st.Warn(os.Stdout, "%s %s permissions %04o (recommend 0700)", label, cleanDir, mode)
		}
	}
	checkPrivateKeyPerms := func(keyPath, label string) {
		cleanKey := filepath.Clean(keyPath)
		// #nosec G703 -- local private key path from operator config
		kfi, kErr := os.Stat(cleanKey)
		if kErr != nil || kfi.IsDir() {
			return
		}
		mode := kfi.Mode().Perm()
		if mode == 0o600 || mode == 0o400 {
			st.OK(os.Stdout, "%s %s (mode %04o)", label, cleanKey, mode)
		} else {
			failures++
			st.Fail(os.Stdout, "%s %s permissions %04o (expected 0600 or 0400)", label, cleanKey, mode)
		}
	}

	if exists {
		cleanCfg := filepath.Clean(cfgPath)
		// #nosec G703 -- operator-supplied local CLI config path
		fi, sErr := os.Stat(cleanCfg)
		if sErr == nil {
			mode := fi.Mode().Perm()
			if mode == 0o600 {
				st.OK(os.Stdout, "config %s (mode %04o)", cfgPath, mode)
			} else {
				st.Warn(os.Stdout, "config %s permissions %04o (recommend 0600)", cfgPath, mode)
			}
		}
		cfgDir := filepath.Dir(cleanCfg)
		if cfgDir == "/etc/vigil" || strings.HasSuffix(cfgDir, "/vigil") {
			checkDirPerms(cfgDir, "config dir")
		}
	} else {
		st.Warn(os.Stdout, "config %s not found (run 'vigil setup')", cfgPath)
	}
	if strings.TrimSpace(cfg.DataDir) != "" {
		checkDirPerms(cfg.DataDir, "data dir")
	}
	if cfg.Role == core.RoleHub {
		checkPrivateKeyPerms(app.HubKeyPath(cfg), "hub Ed25519 key")
	}
	if strings.TrimSpace(cfg.DataDir) != "" {
		tlsDir := filepath.Join(filepath.Clean(cfg.DataDir), "tls")
		// #nosec G703 -- tls dir under operator-configured DataDir
		if entries, rErr := os.ReadDir(tlsDir); rErr == nil {
			for _, ent := range entries {
				if !ent.IsDir() && strings.HasSuffix(strings.ToLower(ent.Name()), ".key") {
					checkPrivateKeyPerms(filepath.Join(tlsDir, ent.Name()), "TLS private key")
				}
			}
		}
	}
	if p := strings.TrimSpace(cfg.Web.TLSKeyPath); p != "" {
		checkPrivateKeyPerms(p, "web TLS key")
	}
	if p := strings.TrimSpace(cfg.Hub.TLSKeyPath); p != "" {
		checkPrivateKeyPerms(p, "hub TLS key")
	}

	if n := len(cfg.Security.OwnerSSHFingerprints); n > 0 {
		st.OK(os.Stdout, "owner SSH fingerprints configured: %d", n)
	} else {
		st.Warn(os.Stdout, "no owner SSH fingerprints configured")
	}

	// Optional CLI integrations.
	st.Section(os.Stdout, "CLI Wrappers")
	for _, bin := range []string{"systemctl", "docker", "ufw", "nft", "cscli", "osqueryi", "lynis"} {
		if p, lErr := exec.LookPath(bin); lErr == nil {
			st.OK(os.Stdout, "%-10s %s", bin, st.Dim(p))
		} else {
			st.Info(os.Stdout, "%-10s %s", bin, st.Dim("not installed (optional)"))
		}
	}

	// Integrations connectivity.
	st.Section(os.Stdout, "Connectivity")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if cfg.Role == core.RoleNode {
		st.Info(os.Stdout, "Database not required for node role")

		// Check 1: hub.url configured & parseable.
		hubURL := strings.TrimSpace(cfg.Hub.URL)
		var hubTCPAddr string
		if hubURL == "" {
			failures++
			st.Fail(os.Stdout, "hub.url is not configured (run 'vigil setup --join <hub-url>')")
		} else if u, uErr := url.Parse(hubURL); uErr != nil || strings.TrimSpace(u.Hostname()) == "" {
			failures++
			st.Fail(os.Stdout, "hub.url %q is invalid", hubURL)
		} else {
			st.OK(os.Stdout, "hub.url configured (%s)", hubURL)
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
			st.Fail(os.Stdout, "node Ed25519 key missing or empty at %s", keyPath)
		} else {
			mode := kfi.Mode().Perm()
			if mode == 0o600 || mode == 0o400 {
				st.OK(os.Stdout, "node Ed25519 key %s (mode %04o)", keyPath, mode)
			} else {
				failures++
				st.Fail(os.Stdout, "node Ed25519 key %s permissions %04o (expected 0600 or 0400)", keyPath, mode)
			}
		}

		// Check 3: Hub endpoint TCP reachability.
		if hubTCPAddr != "" {
			dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
			conn, dErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, "tcp", hubTCPAddr)
			dialCancel()
			if dErr != nil {
				failures++
				st.Fail(os.Stdout, "hub endpoint %s unreachable: %v", hubTCPAddr, dErr)
			} else {
				_ = conn.Close()
				st.OK(os.Stdout, "hub endpoint %s reachable (TCP)", hubTCPAddr)
			}
		}
	} else if cfg.EffectiveDBDriver() == "sqlite" {
		if cfg.Role == core.RoleHub {
			st.Warn(os.Stdout, "SQLite in hub role is suitable for small homelabs (<= ~10 nodes); PostgreSQL 16 is recommended for fleet scale")
		}
		dbPath := filepath.Clean(cfg.EffectiveDBPath())
		target := cfg.EffectiveDBTarget()
		// #nosec G703 -- local SQLite DB path from operator config
		fi, statErr := os.Stat(dbPath)
		var (
			dbStore core.Store
			openErr error
		)
		if statErr == nil {
			mode := fi.Mode().Perm()
			if mode&0o077 != 0 {
				st.Warn(os.Stdout, "SQLite database %s permissions %04o (recommend 0600)", dbPath, mode)
			}
			dbStore, openErr = store.OpenTargetReadOnly(ctx, target, 2)
		} else {
			dbStore, openErr = store.OpenTarget(ctx, target, 2)
		}
		if openErr != nil {
			failures++
			st.Fail(os.Stdout, "SQLite (%s): %v", dbPath, openErr)
		} else {
			if pingErr := dbStore.Ping(ctx); pingErr != nil {
				failures++
				st.Fail(os.Stdout, "SQLite ping (%s): %v", dbPath, pingErr)
			} else {
				st.OK(os.Stdout, "SQLite reachable (%s, WAL mode)", dbPath)
			}
			_ = dbStore.Close()
		}
	} else {
		redacted := cfg.DisplayDBTarget()
		if pgStore, pErr := store.OpenTargetReadOnly(ctx, cfg.EffectiveDBTarget(), 2); pErr != nil {
			failures++
			st.Fail(os.Stdout, "PostgreSQL (%s): %v", redacted, pErr)
			fmt.Fprintf(os.Stdout, "  %s start with: docker run -d --name vigil-postgres --restart unless-stopped -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD='<password>' -e POSTGRES_DB=vigil -p 127.0.0.1:5432:5432 -v vigil-pgdata:/var/lib/postgresql/data postgres:16-alpine  (or pass --db-url)\n", cli.GlyphArrow)
		} else {
			if pingErr := pgStore.Ping(ctx); pingErr != nil {
				failures++
				st.Fail(os.Stdout, "PostgreSQL ping (%s): %v", redacted, pingErr)
			} else {
				st.OK(os.Stdout, "PostgreSQL reachable (%s)", redacted)
			}
			_ = pgStore.Close()
		}
	}

	if hasConfiguredLLM(cfg.Provider) {
		router := llm.NewRouter(cfg.Provider, nil)
		if lErr := router.TestConnection(ctx); lErr != nil {
			failures++
			st.Fail(os.Stdout, "LLM (%s / %s): %v", cfg.Provider.Preset, cfg.Provider.Model, lErr)
		} else {
			st.OK(os.Stdout, "LLM (%s / %s) reachable", cfg.Provider.Preset, cfg.Provider.Model)
		}
	} else {
		st.Info(os.Stdout, "LLM API key not set (deterministic mode)")
	}

	if strings.TrimSpace(cfg.Telegram.BotToken) != "" {
		tc := telegram.NewClient(cfg.Telegram.BotToken)
		if me, tErr := tc.GetMe(ctx); tErr != nil {
			failures++
			st.Fail(os.Stdout, "Telegram bot: %v", tErr)
		} else {
			st.OK(os.Stdout, "Telegram bot @%s reachable", me.Username)
		}
	} else {
		st.Info(os.Stdout, "Telegram bot token not set")
	}

	// Memory/disk check.
	st.Section(os.Stdout, "Resources")
	var fsStat syscall.Statfs_t
	target := filepath.Clean(cfg.DataDir)
	// #nosec G703 -- local data directory from operator config
	if _, sErr := os.Stat(target); sErr != nil {
		target = "/"
	}
	if sErr := syscall.Statfs(target, &fsStat); sErr == nil && fsStat.Bsize > 0 {
		freeBytes := fsStat.Bavail * uint64(fsStat.Bsize)
		st.OK(os.Stdout, "disk free on %s: %s", target, cli.HumanBytes(freeBytes))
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

var (
	migrateOpenFn = func(ctx context.Context, target string) (interface{ Close() error }, error) {
		return store.OpenTarget(ctx, target, 2)
	}
	nodeHealthcheckProcRoot = "/proc"
)

func runMigrate(cfgPath string, args []string) error {
	timeout := 5 * time.Minute
	dbDriverOverride := ""
	dbPathOverride := ""
	dbURLOverride := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil migrate [--db-driver <sqlite|postgres>] [--db-path <path>] [--db-url <dsn>] [--timeout 5m]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Run SQLite or PostgreSQL schema migrations and print the schema version.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --db-driver <driver>    Override database driver (sqlite or postgres)")
			fmt.Fprintln(os.Stdout, "  --db-path <path>        Override SQLite database file path (implies sqlite)")
			fmt.Fprintln(os.Stdout, "  --db-url, --dsn <dsn>   Override PostgreSQL connection URL/DSN (implies postgres)")
			fmt.Fprintln(os.Stdout, "  --timeout <duration>    Migration timeout (default 5m)")
			return nil
		case a == "--db-driver" && i+1 < len(args):
			dbDriverOverride = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--db-driver="):
			dbDriverOverride = strings.TrimSpace(strings.TrimPrefix(a, "--db-driver="))
		case a == "--db-driver":
			return fmt.Errorf("--db-driver requires a value (sqlite or postgres)")
		case a == "--db-path" && i+1 < len(args):
			dbPathOverride = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--db-path="):
			dbPathOverride = strings.TrimSpace(strings.TrimPrefix(a, "--db-path="))
		case a == "--db-path":
			return fmt.Errorf("--db-path requires a file path")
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
			return fmt.Errorf("unknown argument %q (usage: vigil migrate [--db-driver <sqlite|postgres>] [--db-path <path>] [--db-url <dsn>] [--timeout 5m])", a)
		}
	}

	normDriver, err := normalizeSetupDBDriver(dbDriverOverride)
	if err != nil {
		return err
	}
	if dbPathOverride != "" && dbURLOverride != "" {
		return errors.New("--db-path cannot be combined with --db-url/--dsn")
	}
	if normDriver == "sqlite" && dbURLOverride != "" {
		return errors.New("--db-driver sqlite cannot be combined with --db-url/--dsn")
	}
	if normDriver == "postgres" && dbPathOverride != "" {
		return errors.New("--db-driver postgres cannot be combined with --db-path")
	}

	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()

	hasExplicitTarget := normDriver != "" || dbPathOverride != "" || dbURLOverride != ""
	if normDriver != "" {
		cfg.Database.Driver = normDriver
	}
	if dbPathOverride != "" {
		cfg.Database.Driver = "sqlite"
		cfg.Database.Path = dbPathOverride
		cfg.Database.DSN = ""
	}
	if dbURLOverride != "" {
		cfg.Database.Driver = "postgres"
		cfg.Database.DSN = dbURLOverride
	}
	if !hasExplicitTarget && cfg.Role == core.RoleNode {
		return fmt.Errorf("role=node does not use a database (pass --db-path or --db-url explicitly to migrate a database)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	target := cfg.EffectiveDBTarget()
	display := cfg.DisplayDBTarget()
	driverLabel := dbDriverDisplayName(cfg.EffectiveDBDriver())

	dbStore, err := migrateOpenFn(ctx, target)
	if err != nil {
		return fmt.Errorf("migrate %s (%s): %w", strings.ToLower(driverLabel), display, err)
	}
	_ = dbStore.Close()

	ver := store.LatestSchemaVersion()
	st.OK(os.Stdout, "%s schema up to date (version=%d, target=%s)", driverLabel, ver, display)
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
	defer selfConfigReadExitGrace()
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
		tr.Proxy = nil
		// #nosec G402 -- loopback-only unauthenticated healthcheck fallback when TLS cert path is unavailable
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}
		httpsClient := &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: noRedirect}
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
