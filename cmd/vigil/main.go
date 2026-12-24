// Command vigil is the single-binary AI-assisted Linux security, survival,
// and intrusion witness daemon.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"vigil/internal/app"
	"vigil/internal/core"
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

const (
	defaultNodeGoMemLimitBytes int64 = 128 << 20
	defaultHubGoMemLimitBytes  int64 = 384 << 20
)

func goMemLimitBytesForRole(role core.Role) int64 {
	if role == core.RoleNode {
		return defaultNodeGoMemLimitBytes
	}
	return defaultHubGoMemLimitBytes
}

// applyRoleMemoryLimit sets Go's soft memory limit according to role when
// GOMEMLIMIT is not explicitly set in the environment, preventing cgroup OOM kills
// under MemoryMax on constrained VPS hosts.
func applyRoleMemoryLimit(role core.Role) (limit int64, applied bool) {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return 0, false
	}
	limit = goMemLimitBytesForRole(role)
	debug.SetMemoryLimit(limit)
	return limit, true
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		st := newStyler(os.Stderr)
		st.fail(os.Stderr, "%v", err)
		os.Exit(1)
	}
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid log level %q (expected debug, info, warn, or error)", raw)
	}
}

func parseLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	default:
		return "", fmt.Errorf("invalid log format %q (expected text or json)", raw)
	}
}

func newLogHandler(w io.Writer, lvl slog.Level, format string) slog.Handler {
	opts := &slog.HandlerOptions{Level: lvl}
	if format == "json" {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

func configureLogger(flagLevel, flagFormat string) error {
	rawLevel := strings.TrimSpace(flagLevel)
	if rawLevel == "" {
		rawLevel = strings.TrimSpace(os.Getenv("VIGIL_LOG_LEVEL"))
	}
	lvl, err := parseLogLevel(rawLevel)
	if err != nil {
		return err
	}
	rawFormat := strings.TrimSpace(flagFormat)
	if rawFormat == "" {
		rawFormat = strings.TrimSpace(os.Getenv("VIGIL_LOG_FORMAT"))
	}
	format, err := parseLogFormat(rawFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(newLogHandler(os.Stderr, lvl, format)))
	return nil
}

func run(args []string) error {
	cfgFlag, logLevelFlag, logFormatFlag, rest, err := extractGlobalFlags(args)
	if err != nil {
		return err
	}
	if err := configureLogger(logLevelFlag, logFormatFlag); err != nil {
		return err
	}
	if len(rest) == 0 {
		printUsage(os.Stdout)
		return nil
	}

	cmd := rest[0]
	cmdArgs := rest[1:]
	cfgPath := app.ResolveConfigPath(cfgFlag)

	switch cmd {
	case "start":
		if handled, err := checkNoArgsSubcommand("start", "Run daemon in configured role (solo, hub, or node).", cmdArgs); handled {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
		if err != nil {
			return err
		}
		if !exists {
			st := newStyler(os.Stdout)
			st.warn(os.Stdout, "no config at %s; running with defaults (run 'vigil setup' to persist)", cfgPath)
		}
		applyRoleMemoryLimit(cfg.Role)
		return app.Run(ctx, cfg, cfgPath)
	case "setup":
		return runSetup(cfgPath, cmdArgs)
	case "migrate":
		return runMigrate(cfgPath, cmdArgs)
	case "status":
		return runStatus(cfgPath, cmdArgs)
	case "scan":
		if handled, err := checkNoArgsSubcommand("scan", "Run immediate deterministic security & survival scan.", cmdArgs); handled {
			return err
		}
		return runScan(cfgPath)
	case "hunt":
		if handled, err := checkNoArgsSubcommand("hunt", "Run AI threat hunt (or deterministic summary).", cmdArgs); handled {
			return err
		}
		return runHunt(cfgPath)
	case "vulns":
		if handled, err := checkNoArgsSubcommand("vulns", "Inventory packages/binaries and check OSV.dev + CISA KEV.", cmdArgs); handled {
			return err
		}
		return runVulns(cfgPath)
	case "doctor":
		if handled, err := checkNoArgsSubcommand("doctor", "Verify host capabilities, config perms, and integrations.", cmdArgs); handled {
			return err
		}
		return runDoctor(cfgPath)
	case "work":
		return runWork(cfgPath, cmdArgs)
	case "undo":
		return runUndo(cfgPath, cmdArgs)
	case "nodes":
		return runNodes(cfgPath, cmdArgs)
	case "token":
		if handled, err := checkNoArgsSubcommand("token", "Print Web UI access token, local URL, and SSH tunnel command.", cmdArgs); handled {
			return err
		}
		return runToken(cfgPath)
	case "healthcheck":
		return runHealthcheck(cfgPath, cmdArgs)
	case "version", "-v", "--version":
		fmt.Printf("%s vigil %s (%s, %s)\n", glyphBrand, Version, Commit, BuildDate)
		return nil
	case "help", "-h", "--help":
		printUsage(os.Stdout)
		return nil
	default:
		printUsage(os.Stderr)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func checkNoArgsSubcommand(cmd, summary string, args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	for _, a := range args {
		if isHelpFlag(a) {
			fmt.Fprintf(os.Stdout, "Usage: vigil %s [global flags]\n\n%s\n", cmd, summary)
			return true, nil
		}
	}
	return true, fmt.Errorf("unknown argument %q (usage: vigil %s [global flags])", args[0], cmd)
}

// extractGlobalFlags pulls --config / -c, --log-level, and --log-format out
// regardless of whether they precede or follow the subcommand.
func extractGlobalFlags(args []string) (cfgPath, logLevel, logFormat string, rest []string, err error) {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-c":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", nil, fmt.Errorf("flag %s requires a config file path", a)
			}
			cfgPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--config="))
			if val == "" {
				return "", "", "", nil, fmt.Errorf("flag --config requires a non-empty config file path")
			}
			cfgPath = val
		case strings.HasPrefix(a, "-c="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-c="))
			if val == "" {
				return "", "", "", nil, fmt.Errorf("flag -c requires a non-empty config file path")
			}
			cfgPath = val
		case a == "--log-level":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", nil, fmt.Errorf("flag --log-level requires a level (debug, info, warn, error)")
			}
			logLevel = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-level="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-level="))
			if val == "" {
				return "", "", "", nil, fmt.Errorf("flag --log-level requires a non-empty level (debug, info, warn, error)")
			}
			logLevel = val
		case a == "--log-format":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", nil, fmt.Errorf("flag --log-format requires a format (text or json)")
			}
			logFormat = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-format="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-format="))
			if val == "" {
				return "", "", "", nil, fmt.Errorf("flag --log-format requires a non-empty format (text or json)")
			}
			logFormat = val
		default:
			out = append(out, a)
		}
	}
	return cfgPath, logLevel, logFormat, out, nil
}

func printUsage(w *os.File) {
	st := newStyler(w)
	st.header(w, "autonomous Linux survival & security sentinel")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  vigil <command> [flags]")
	fmt.Fprintln(w)
	tw := newTable(w)
	rows := [][2]string{
		{"start", "Run daemon in configured role (solo, hub, or node)"},
		{"setup", "Configure vigil interactively or via flags"},
		{"migrate", "Run PostgreSQL schema migrations and print schema version"},
		{"status", "Show survival snapshot, ports, services, and spend (--json)"},
		{"scan", "Run immediate deterministic security & survival scan"},
		{"hunt", "Run AI threat hunt (or deterministic summary)"},
		{"vulns", "Inventory packages/binaries and check OSV.dev + CISA KEV"},
		{"doctor", "Verify host capabilities, config perms, and integrations"},
		{"work [dur]", "Open a quiet deploy/maintenance window (default 30m)"},
		{"undo <id>", "Revert a journaled remediation action"},
		{"nodes re-pin <id>", "Authorize planned binary upgrade for a hub node"},
		{"token", "Print Web UI access token, URL, and SSH tunnel command"},
		{"nodes set-cloud <id>", "Bind Layer-4 cloud kill-switch provider & instance ID on the hub"},
		{"healthcheck", "Role-aware liveness probe (API+DB for solo/hub; daemon+key for node)"},
		{"version", "Print version, commit, and build date"},
	}
	for _, r := range rows {
		fmt.Fprintf(tw, "  %s\t%s\n", r[0], st.dim(r[1]))
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  -c, --config <path>      Config file path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "      --log-level <lvl>    Structured log level: debug, info, warn, error (env VIGIL_LOG_LEVEL)")
	fmt.Fprintln(w, "      --log-format <fmt>   Structured log format: text, json (env VIGIL_LOG_FORMAT)")
}
