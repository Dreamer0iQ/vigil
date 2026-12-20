// Command vigil is the single-binary AI-assisted Linux security, survival,
// and intrusion witness daemon.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"vigil/internal/app"
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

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

func configureLogger(flagLevel string) error {
	raw := strings.TrimSpace(flagLevel)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("VIGIL_LOG_LEVEL"))
	}
	lvl, err := parseLogLevel(raw)
	if err != nil {
		return err
	}
	handler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl})
	slog.SetDefault(slog.New(handler))
	return nil
}

func run(args []string) error {
	cfgFlag, logLevelFlag, rest, err := extractGlobalFlags(args)
	if err != nil {
		return err
	}
	if err := configureLogger(logLevelFlag); err != nil {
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
		return app.Run(ctx, cfg, cfgPath)
	case "setup":
		return runSetup(cfgPath, cmdArgs)
	case "migrate":
		return runMigrate(cfgPath, cmdArgs)
	case "status":
		return runStatus(cfgPath, cmdArgs)
	case "scan":
		return runScan(cfgPath)
	case "hunt":
		return runHunt(cfgPath)
	case "vulns":
		return runVulns(cfgPath)
	case "doctor":
		return runDoctor(cfgPath)
	case "work":
		return runWork(cfgPath, cmdArgs)
	case "undo":
		return runUndo(cfgPath, cmdArgs)
	case "nodes":
		return runNodes(cfgPath, cmdArgs)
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

// extractGlobalConfigFlag pulls --config / -c out regardless of whether it
// precedes or follows the subcommand.
func extractGlobalConfigFlag(args []string) (string, []string, error) {
	cfgPath, _, rest, err := extractGlobalFlags(args)
	return cfgPath, rest, err
}

// extractGlobalFlags pulls --config / -c and --log-level out regardless of whether
// they precede or follow the subcommand.
func extractGlobalFlags(args []string) (cfgPath, logLevel string, rest []string, err error) {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-c":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", nil, fmt.Errorf("flag %s requires a config file path", a)
			}
			cfgPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--config="))
			if val == "" {
				return "", "", nil, fmt.Errorf("flag --config requires a non-empty config file path")
			}
			cfgPath = val
		case strings.HasPrefix(a, "-c="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-c="))
			if val == "" {
				return "", "", nil, fmt.Errorf("flag -c requires a non-empty config file path")
			}
			cfgPath = val
		case a == "--log-level":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", nil, fmt.Errorf("flag --log-level requires a level (debug, info, warn, error)")
			}
			logLevel = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-level="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-level="))
			if val == "" {
				return "", "", nil, fmt.Errorf("flag --log-level requires a non-empty level (debug, info, warn, error)")
			}
			logLevel = val
		default:
			out = append(out, a)
		}
	}
	return cfgPath, logLevel, out, nil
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
		{"healthcheck", "Role-aware liveness probe (API+DB for solo/hub; daemon+key for node)"},
		{"version", "Print version, commit, and build date"},
	}
	for _, r := range rows {
		fmt.Fprintf(tw, "  %s\t%s\n", r[0], st.dim(r[1]))
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  -c, --config <path>     Config file path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "      --log-level <lvl>   Structured log level: debug, info, warn, error (env VIGIL_LOG_LEVEL)")
}
