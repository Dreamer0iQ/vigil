// Command vigil-execd is Vigil's minimal privileged execution and fanotify
// relay daemon. It listens exclusively on a local Unix domain socket, verifies
// every caller via Linux SO_PEERCRED, enforces a single PolicyGuard gate with
// strict lowercase JSON canonicalization, and executes only strictly allowlisted
// typed remediation actions.
//
// Zero HTTP, zero network listeners, zero LLM/Web/Telegram/Cloud/Store/Collector imports.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"vigil/internal/actions"
	"vigil/internal/config"
	"vigil/internal/execd"
	"vigil/internal/policy"
)

const (
	defaultExecdDataDir       = "/var/lib/vigil-execd"
	defaultDeadmanRevertLimit = 45 * time.Second
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type execdOptions struct {
	SocketPath   string
	ConfigPath   string
	DataDir      string
	AllowUID     int
	AllowUser    string
	AllowRoot    bool
	SocketGroup  string
	Fanotify     bool
	LogLevel     string
	LogFormat    string
	Subcommand   string
	DeadmanActID string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vigil-execd: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch strings.TrimSpace(args[0]) {
		case "version", "-v", "--version":
			fmt.Fprintf(stdout, "vigil-execd %s (%s, %s)\n", Version, Commit, BuildDate)
			return nil
		case "help", "-h", "--help":
			printUsage(stdout)
			return nil
		case "start":
			args = args[1:]
		}
	}

	opts, helped, err := parseFlags(args, stdout)
	if err != nil {
		return err
	}
	if helped {
		return nil
	}
	if err := configureLogger(opts.LogLevel, opts.LogFormat, stderr); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if opts.Subcommand == "deadman-revert" {
		return runDeadmanRevert(ctx, opts, stdout)
	}
	return runExecd(ctx, opts)
}

func parseFlags(args []string, out io.Writer) (execdOptions, bool, error) {
	opts := execdOptions{
		SocketPath:  execd.DefaultSocketPath,
		ConfigPath:  "/etc/vigil/config.yaml",
		DataDir:     defaultExecdDataDir,
		AllowUID:    -1,
		AllowUser:   "vigil",
		SocketGroup: "vigil",
		Fanotify:    true,
	}

	if len(args) > 0 && strings.TrimSpace(args[0]) == "deadman-revert" {
		return parseDeadmanRevertFlags(opts, args[1:], out)
	}

	fs := flag.NewFlagSet("vigil-execd", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.SocketPath, "socket", opts.SocketPath, "Unix domain socket path")
	fs.StringVar(&opts.ConfigPath, "config", opts.ConfigPath, "Vigil YAML configuration path")
	fs.StringVar(&opts.ConfigPath, "c", opts.ConfigPath, "Vigil YAML configuration path (shorthand)")
	fs.StringVar(&opts.DataDir, "data-dir", opts.DataDir, "Isolated state directory for journal snapshots and forensic evidence")
	fs.IntVar(&opts.AllowUID, "allow-uid", opts.AllowUID, "Explicit numeric peer UID permitted via SO_PEERCRED (overrides --allow-user when >= 0)")
	fs.StringVar(&opts.AllowUser, "allow-user", opts.AllowUser, "System username permitted via SO_PEERCRED")
	fs.BoolVar(&opts.AllowRoot, "allow-root", opts.AllowRoot, "Also allow UID 0 peers over SO_PEERCRED")
	fs.StringVar(&opts.SocketGroup, "socket-group", opts.SocketGroup, "Unix group owning the 0660 socket")
	fs.BoolVar(&opts.Fanotify, "fanotify", opts.Fanotify, "Enable privileged Linux fanotify watcher relay")
	fs.StringVar(&opts.LogLevel, "log-level", "", "Log level: debug, info, warn, error (env VIGIL_LOG_LEVEL)")
	fs.StringVar(&opts.LogFormat, "log-format", "", "Log format: text, json (env VIGIL_LOG_FORMAT)")
	showVersion := fs.Bool("version", false, "Print version and exit")
	showVersionShort := fs.Bool("v", false, "Print version and exit")
	fs.Usage = func() { printUsage(out) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, true, nil
		}
		return opts, false, err
	}
	if *showVersion || *showVersionShort {
		fmt.Fprintf(out, "vigil-execd %s (%s, %s)\n", Version, Commit, BuildDate)
		return opts, true, nil
	}
	if fs.NArg() > 0 {
		switch fs.Arg(0) {
		case "version":
			fmt.Fprintf(out, "vigil-execd %s (%s, %s)\n", Version, Commit, BuildDate)
			return opts, true, nil
		case "deadman-revert":
			return parseDeadmanRevertFlags(opts, fs.Args()[1:], out)
		default:
			return opts, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
	}
	return opts, false, nil
}

func parseDeadmanRevertFlags(base execdOptions, args []string, out io.Writer) (execdOptions, bool, error) {
	opts := base
	opts.Subcommand = "deadman-revert"

	fs := flag.NewFlagSet("vigil-execd deadman-revert", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.ConfigPath, "config", opts.ConfigPath, "Vigil YAML configuration path")
	fs.StringVar(&opts.ConfigPath, "c", opts.ConfigPath, "Vigil YAML configuration path (shorthand)")
	fs.StringVar(&opts.DataDir, "data-dir", opts.DataDir, "Isolated state directory for journal snapshots and forensic evidence")
	fs.StringVar(&opts.LogLevel, "log-level", opts.LogLevel, "Log level: debug, info, warn, error")
	fs.StringVar(&opts.LogFormat, "log-format", opts.LogFormat, "Log format: text, json")
	fs.Usage = func() {
		fmt.Fprintln(out, "Usage: vigil-execd deadman-revert [--config <path>] [--data-dir <path>] <action_id>")
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Execute Dead-Man's Switch auto-revert for an unconfirmed local privileged action.")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, true, nil
		}
		return opts, false, err
	}
	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return opts, false, errors.New("usage: vigil-execd deadman-revert [--config <path>] [--data-dir <path>] <action_id>")
	}
	if fs.NArg() > 1 {
		return opts, false, fmt.Errorf("unexpected extra argument %q", fs.Arg(1))
	}
	opts.DeadmanActID = strings.TrimSpace(fs.Arg(0))
	return opts, false, nil
}

func resolveExecdDataDir(raw string) string {
	d := strings.TrimSpace(raw)
	if d == "" {
		return defaultExecdDataDir
	}
	return d
}

// initExecdCore wires PolicyGuard, Redactor, Journal, and PrivilegedRegistry
// and registers all canonical reverters BEFORE running startup Dead-Man recovery
// so expired network actions revert cleanly on daemon restart.
func initExecdCore(
	ctx context.Context,
	cfg *config.Config,
	opts execdOptions,
	dataDir string,
	depsOverride func(*execd.PrivilegedDeps),
) (*policy.Guard, *policy.Redactor, *policy.Journal, *execd.PrivilegedRegistry, int, error) {
	guard := policy.NewGuard(cfg)
	seedProtectedInfraLiterals(guard, cfg)
	redactor := policy.NewRedactor()
	journal := policy.NewJournal(dataDir, nil, cfg.Security.DeadmanMinutes)
	journal.SetLocalNodeID(cfg.NodeName)
	if strings.TrimSpace(opts.ConfigPath) != "" {
		journal.SetConfigPath(opts.ConfigPath)
	}
	journal.SetDeadmanDataDir(dataDir)

	deps := execd.PrivilegedDeps{
		NodeID:   cfg.NodeName,
		DataDir:  dataDir,
		Guard:    guard,
		Journal:  journal,
		Redactor: redactor,
	}
	if depsOverride != nil {
		depsOverride(&deps)
	}
	registry := execd.NewPrivilegedRegistry(deps)
	reverted, rErr := journal.RevertExpiredDeadman(ctx)
	return guard, redactor, journal, registry, reverted, rErr
}

func runDeadmanRevert(ctx context.Context, opts execdOptions, stdout io.Writer) error {
	actionID := strings.TrimSpace(opts.DeadmanActID)
	if actionID == "" {
		return errors.New("usage: vigil-execd deadman-revert [--config <path>] [--data-dir <path>] <action_id>")
	}
	cfg, err := loadConfigOrDefault(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", opts.ConfigPath, err)
	}
	dataDir := resolveExecdDataDir(opts.DataDir)

	guard := policy.NewGuard(cfg)
	seedProtectedInfraLiterals(guard, cfg)
	journal := policy.NewJournal(dataDir, nil, cfg.Security.DeadmanMinutes)
	journal.SetLocalNodeID(cfg.NodeName)
	if strings.TrimSpace(opts.ConfigPath) != "" {
		journal.SetConfigPath(opts.ConfigPath)
	}
	journal.SetDeadmanDataDir(dataDir)
	journal.SetUseSystemdRun(false)
	defer journal.Close()
	actions.RegisterDefaultRevertersWithDeps(journal, actions.Deps{
		NodeID:  cfg.NodeName,
		DataDir: dataDir,
		Guard:   guard,
		Journal: journal,
	})

	opCtx, cancel := context.WithTimeout(ctx, defaultDeadmanRevertLimit)
	defer cancel()

	rec, err := journal.DeadmanRevertAction(opCtx, actionID)
	if err != nil {
		return fmt.Errorf("deadman-revert %s: %w", actionID, err)
	}
	fmt.Fprintf(stdout, "auto-reverted %s (%s %s)\n", rec.ID, rec.ActionType, rec.Target)
	return nil
}

func loadConfigOrDefault(cfgPath string) (*config.Config, error) {
	cfg, err := config.Load(cfgPath)
	if err == nil {
		if strings.TrimSpace(cfg.DataDir) == "" {
			cfg.DataDir = "/var/lib/vigil-agent"
		}
		if strings.TrimSpace(cfg.NodeName) == "" {
			if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
				cfg.NodeName = hn
			} else {
				cfg.NodeName = "local"
			}
		}
		return cfg, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.DefaultConfig()
		cfg.DataDir = "/var/lib/vigil-agent"
		cfg.ApplyEnvOverrides()
		if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
			cfg.NodeName = hn
		}
		return cfg, nil
	}
	return nil, err
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vigil-execd [flags] | deadman-revert [flags] <action_id> | version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Minimal privileged Unix-socket execution & fanotify relay daemon for Vigil.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --socket <path>        Unix domain socket path (default /run/vigil/execd.sock)")
	fmt.Fprintln(w, "  --config, -c <path>    Config YAML path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "  --data-dir <path>      Isolated state dir for journal & evidence (default /var/lib/vigil-execd)")
	fmt.Fprintln(w, "  --allow-uid <uid>      Numeric peer UID allowed via SO_PEERCRED (overrides --allow-user)")
	fmt.Fprintln(w, "  --allow-user <name>    System user allowed via SO_PEERCRED (default vigil)")
	fmt.Fprintln(w, "  --allow-root           Explicitly permit UID 0 peers over SO_PEERCRED")
	fmt.Fprintln(w, "  --socket-group <name>  Group ownership for 0660 socket (default vigil)")
	fmt.Fprintln(w, "  --fanotify             Enable privileged fanotify canary watcher relay (default true)")
	fmt.Fprintln(w, "  --log-level <lvl>      Structured log level (debug, info, warn, error)")
	fmt.Fprintln(w, "  --log-format <fmt>     Structured log format (text, json)")
	fmt.Fprintln(w, "  -v, --version          Print version and exit")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  deadman-revert <id>    Execute Dead-Man's Switch auto-revert for an unconfirmed action")
}

func configureLogger(flagLevel, flagFormat string, w io.Writer) error {
	rawLevel := strings.TrimSpace(flagLevel)
	if rawLevel == "" {
		rawLevel = strings.TrimSpace(os.Getenv("VIGIL_LOG_LEVEL"))
	}
	var lvl slog.Level
	switch strings.ToLower(rawLevel) {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return fmt.Errorf("invalid log level %q", rawLevel)
	}

	rawFormat := strings.TrimSpace(flagFormat)
	if rawFormat == "" {
		rawFormat = strings.TrimSpace(os.Getenv("VIGIL_LOG_FORMAT"))
	}
	opts := &slog.HandlerOptions{Level: lvl}
	switch strings.ToLower(rawFormat) {
	case "", "text":
		slog.SetDefault(slog.New(slog.NewTextHandler(w, opts)))
	case "json":
		slog.SetDefault(slog.New(slog.NewJSONHandler(w, opts)))
	default:
		return fmt.Errorf("invalid log format %q", rawFormat)
	}
	return nil
}

// seedProtectedInfraLiterals extracts literal IP addresses from configured control-plane
// endpoints (Hub URL, LLM provider URLs, webhook/cloud endpoints) strictly offline without
// performing any DNS lookups or network I/O (safe under systemd IPAddressDeny=any).
func seedProtectedInfraLiterals(guard *policy.Guard, cfg *config.Config) {
	if guard == nil || cfg == nil {
		return
	}
	raws := []string{
		cfg.Hub.URL,
		cfg.Provider.BaseURL,
		cfg.Provider.Tier2BaseURL,
		cfg.Provider.FallbackBaseURL,
		cfg.Alerting.AlertWebhookURL,
		cfg.Cloud.Endpoint,
		cfg.Cloud.WebhookURL,
	}
	if h := strings.TrimSpace(cfg.Database.Host); h != "" {
		raws = append(raws, h)
	}
	for _, raw := range raws {
		host := strings.TrimSpace(raw)
		if host == "" {
			continue
		}
		if strings.Contains(host, "://") {
			if u, err := url.Parse(host); err == nil {
				host = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" {
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil && addr.IsValid() {
			guard.AddProtectedInfraIPs(addr.Unmap().WithZone("").String())
		}
	}
}
