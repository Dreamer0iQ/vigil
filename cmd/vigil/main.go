// Command vigil is the single-binary AI-assisted Linux security, survival,
// and intrusion witness daemon.
package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"

	"vigil/internal/tui"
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
		st.fail(os.Stderr, "%s", tui.SanitizeTerminalText(err.Error(), false))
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

func isHelpFlag(arg string) bool {
	switch strings.TrimSpace(arg) {
	case "-h", "--help", "-help":
		return true
	default:
		return false
	}
}

func run(args []string) error {
	cfgFlag, hubFlag, logLevelFlag, logFormatFlag, rest, err := extractGlobalFlags(args)
	if err != nil {
		return err
	}
	if err := configureLogger(logLevelFlag, logFormatFlag); err != nil {
		return err
	}

	cfgPath := resolveConfigPath(cfgFlag)
	if len(rest) == 0 {
		if isInteractiveTTY() && (hubFlag != "" || runtime.GOOS != "linux" || (!hasLocalConfig(cfgPath) && hasAnyRemoteHub())) {
			return runTUI(hubFlag, nil)
		}
		printUsage(os.Stdout)
		return nil
	}

	cmd := rest[0]
	cmdArgs := rest[1:]
	useRemote := shouldUseRemote(hubFlag, cfgFlag, cfgPath)

	switch cmd {
	// Interactive Sentinel TUI & SSH Hub management
	case "ui", "tui", "dash", "top":
		return runTUI(hubFlag, cmdArgs)
	case "connect", "add", "pair":
		return runConnect(cmdArgs)
	case "hubs", "remote":
		return runHubs(cmdArgs)

	// Client-first remote commands
	case "incidents", "inc", "alerts":
		return runRemoteIncidents(hubFlag, cmdArgs)
	case "cron", "crons", "timers":
		return runRemoteCron(hubFlag, cmdArgs)
	case "clean":
		return runRemoteClean(hubFlag, cmdArgs)
	case "ask":
		return runRemoteAsk(hubFlag, cmdArgs)
	case "approve", "resolve":
		return runRemoteResolve(hubFlag, cmdArgs)
	case "mute":
		return runRemoteMute(hubFlag, cmdArgs)

	// Dual-mode commands (remote SSH Hub when client/remote active, else local Linux daemon)
	case "status", "ls":
		if useRemote {
			return runRemoteStatus(hubFlag, cmdArgs)
		}
		return dispatchLocalStatus(cfgPath, cmdArgs)
	case "vulns", "cve":
		if useRemote {
			return runRemoteVulns(hubFlag, cmdArgs)
		}
		if handled, err := checkNoArgsSubcommand("vulns", "Inventory packages/binaries and check OSV.dev + CISA KEV.", cmdArgs); handled {
			return err
		}
		return dispatchLocalVulns(cfgPath)
	case "scan":
		if useRemote {
			return runRemoteScan(hubFlag, cmdArgs)
		}
		if handled, err := checkNoArgsSubcommand("scan", "Run immediate deterministic security & survival scan.", cmdArgs); handled {
			return err
		}
		return dispatchLocalScan(cfgPath)
	case "hunt":
		if useRemote {
			return runRemoteHunt(hubFlag, cmdArgs)
		}
		if handled, err := checkNoArgsSubcommand("hunt", "Run AI threat hunt (or deterministic summary).", cmdArgs); handled {
			return err
		}
		return dispatchLocalHunt(cfgPath)
	case "work":
		if useRemote {
			return runRemoteWork(hubFlag, cmdArgs)
		}
		return dispatchLocalWork(cfgPath, cmdArgs)
	case "autonomy", "auto", "autonomous":
		if useRemote {
			return runRemoteAutonomy(hubFlag, cmdArgs)
		}
		return dispatchLocalAutonomy(cfgPath, cmdArgs)
	case "mode", "aimode", "ai-mode":
		if useRemote {
			return runRemoteAIMode(hubFlag, cmdArgs)
		}
		return dispatchLocalAIMode(cfgPath, cmdArgs)
	case "undo":
		if useRemote {
			return runRemoteUndo(hubFlag, cmdArgs)
		}
		return dispatchLocalUndo(cfgPath, cmdArgs)
	case "nodes":
		if useRemote {
			return runRemoteNodes(hubFlag, cmdArgs)
		}
		return dispatchLocalNodes(cfgPath, cmdArgs)

	// Linux daemon commands
	case "start":
		if handled, err := checkNoArgsSubcommand("start", "Run daemon in configured role (solo, hub, or node).", cmdArgs); handled {
			return err
		}
		return dispatchLocalStart(cfgPath)
	case "setup":
		return dispatchLocalSetup(cfgPath, cmdArgs)
	case "migrate":
		return dispatchLocalMigrate(cfgPath, cmdArgs)
	case "doctor":
		if handled, err := checkNoArgsSubcommand("doctor", "Verify host capabilities, config perms, and integrations.", cmdArgs); handled {
			return err
		}
		return dispatchLocalDoctor(cfgPath)
	case "token":
		if handled, err := checkNoArgsSubcommand("token", "Print Web UI access token, local URL, and SSH tunnel command.", cmdArgs); handled {
			return err
		}
		return dispatchLocalToken(cfgPath)
	case "healthcheck":
		return dispatchLocalHealthcheck(cfgPath, cmdArgs)
	case "chain":
		return dispatchLocalChain(cfgPath, cmdArgs)
	case "archive-chain":
		return dispatchLocalArchiveChain(cfgPath, cmdArgs)
	case "deadman-revert":
		return dispatchLocalDeadmanRevert(cfgPath, cmdArgs)

	case "upd", "update":
		return runUpdate(cfgPath, cmdArgs)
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

// detectPrimaryCommand identifies the first positional subcommand name in args
// before any "--" delimiter, skipping known value-taking global flags.
func detectPrimaryCommand(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		switch a {
		case "--config", "-c", "-H", "--remote", "--hub", "--log-level", "--log-format":
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

// parseAutonomyArgs parses optional [status|on|off] arguments for `vigil autonomy`.
// Returns desiredAction ("status", "on", "off"), helped=true if help was requested, or err.
func parseAutonomyArgs(args []string) (action string, helped bool, err error) {
	if len(args) == 0 {
		return "status", false, nil
	}
	for _, a := range args {
		if isHelpFlag(a) {
			fmt.Fprintln(os.Stdout, "Usage: vigil autonomy [on|off|status]   (aliases: auto, autonomous)")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Inspect or toggle opt-in Autonomous Sentinel Mode on the connected Vigil Hub or local daemon.")
			return "", true, nil
		}
	}
	if len(args) > 1 {
		return "", false, fmt.Errorf("unexpected extra argument %q (usage: vigil autonomy [on|off|status])", args[1])
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "status":
		return "status", false, nil
	case "on", "enable", "enabled", "true", "1":
		return "on", false, nil
	case "off", "disable", "disabled", "false", "0":
		return "off", false, nil
	default:
		return "", false, fmt.Errorf("invalid argument %q (expected on, off, or status)", args[0])
	}
}

// parseAIModeArgs parses optional [status|eco|balanced|deep] arguments for `vigil mode`.
func parseAIModeArgs(args []string) (mode string, helped bool, err error) {
	if len(args) == 0 {
		return "status", false, nil
	}
	for _, a := range args {
		if isHelpFlag(a) {
			fmt.Fprintln(os.Stdout, "Usage: vigil mode [eco|balanced|deep|status]   (aliases: aimode, ai-mode)")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Inspect or change LLM coverage & depth mode on the connected Vigil Hub or local daemon.")
			fmt.Fprintln(os.Stdout, "  eco       Minimal spend (routine noise & simple resolves on $0 Tier-0; Protected Core + Clean AI always active)")
			fmt.Fprintln(os.Stdout, "  balanced  Optimal balance (LLM on real outages/vulns/incidents without excessive thinking tokens on routine)")
			fmt.Fprintln(os.Stdout, "  deep      Full LLM triage, verification, and deep thinking across all eligible events")
			return "", true, nil
		}
	}
	if len(args) > 1 {
		return "", false, fmt.Errorf("unexpected extra argument %q (usage: vigil mode [eco|balanced|deep|status])", args[1])
	}
	arg := strings.ToLower(strings.TrimSpace(args[0]))
	switch arg {
	case "status":
		return "status", false, nil
	case "eco", "balanced", "deep":
		return arg, false, nil
	default:
		return "", false, fmt.Errorf("invalid argument %q (expected eco, balanced, deep, or status)", args[0])
	}
}

// extractGlobalFlags pulls --config / -c, --hub / -H / --remote, --log-level,
// and --log-format out regardless of whether they precede or follow the subcommand.
// Stops extracting flags at "--", stops extracting flags once positional prompt args
// begin for "ask", and preserves "--hub" whenever the subcommand is "setup" (even if
// "--hub" precedes "setup").
func extractGlobalFlags(args []string) (cfgPath, hubFlag, logLevel, logFormat string, rest []string, err error) {
	primaryCmd := detectPrimaryCommand(args)
	isSetupCmd := primaryCmd == "setup"
	isAskCmd := primaryCmd == "ask"

	out := make([]string, 0, len(args))
	var deferredSetupHub []string
	seenSubcommand := false
	inAskPrompt := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if inAskPrompt {
			out = append(out, args[i:]...)
			break
		}
		// Inside "ask" prior to positional prompt words, preserve ask's own --node/-n flag
		// without treating its value as the start of the prompt.
		if isAskCmd && seenSubcommand {
			if a == "--node" || a == "-n" {
				out = append(out, a)
				if i+1 < len(args) {
					out = append(out, args[i+1])
					i++
				}
				continue
			}
			if strings.HasPrefix(a, "--node=") {
				out = append(out, a)
				continue
			}
		}

		switch {
		case a == "--config" || a == "-c":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", "", nil, fmt.Errorf("flag %s requires a config file path", a)
			}
			cfgPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--config="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag --config requires a non-empty config file path")
			}
			cfgPath = val
		case strings.HasPrefix(a, "-c="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-c="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag -c requires a non-empty config file path")
			}
			cfgPath = val
		case a == "--hub" && isSetupCmd:
			if !seenSubcommand {
				deferredSetupHub = append(deferredSetupHub, a)
				if i+1 < len(args) {
					deferredSetupHub = append(deferredSetupHub, args[i+1])
					i++
				}
			} else {
				out = append(out, a)
				if i+1 < len(args) {
					out = append(out, args[i+1])
					i++
				}
			}
		case strings.HasPrefix(a, "--hub=") && isSetupCmd:
			if !seenSubcommand {
				deferredSetupHub = append(deferredSetupHub, a)
			} else {
				out = append(out, a)
			}
		case a == "-H" || a == "--remote" || (a == "--hub" && !isSetupCmd):
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", "", nil, fmt.Errorf("flag %s requires a hub profile name", a)
			}
			hubFlag = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "-H="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-H="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag -H requires a non-empty hub profile name")
			}
			hubFlag = val
		case strings.HasPrefix(a, "--remote="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--remote="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag --remote requires a non-empty hub profile name")
			}
			hubFlag = val
		case strings.HasPrefix(a, "--hub=") && !isSetupCmd:
			val := strings.TrimSpace(strings.TrimPrefix(a, "--hub="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag --hub requires a non-empty hub profile name")
			}
			hubFlag = val
		case a == "--log-level":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", "", nil, fmt.Errorf("flag --log-level requires a level (debug, info, warn, error)")
			}
			logLevel = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-level="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-level="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag --log-level requires a non-empty level (debug, info, warn, error)")
			}
			logLevel = val
		case a == "--log-format":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", "", nil, fmt.Errorf("flag --log-format requires a format (text or json)")
			}
			logFormat = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-format="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-format="))
			if val == "" {
				return "", "", "", "", nil, fmt.Errorf("flag --log-format requires a non-empty format (text or json)")
			}
			logFormat = val
		default:
			out = append(out, a)
			if !seenSubcommand && !strings.HasPrefix(a, "-") {
				seenSubcommand = true
				if len(deferredSetupHub) > 0 {
					out = append(out, deferredSetupHub...)
					deferredSetupHub = nil
				}
			} else if isAskCmd && seenSubcommand && !strings.HasPrefix(a, "-") {
				inAskPrompt = true
			}
		}
	}
	if len(deferredSetupHub) > 0 {
		out = append(out, deferredSetupHub...)
	}
	return cfgPath, hubFlag, logLevel, logFormat, out, nil
}

func printUsage(w *os.File) {
	st := newStyler(w)
	st.header(w, "autonomous Linux survival & security sentinel")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  vigil [command] [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Laptop TUI & SSH Control (macOS / Linux / Windows):")
	rtw := newTable(w)
	remoteRows := [][2]string{
		{"ui [tab]", "Launch interactive Sentinel TUI (aliases: tui, dash, top)"},
		{"connect [target]", "Pair a remote Linux Hub over SSH key (aliases: add, pair)"},
		{"hubs [ls|use|rm]", "List, switch, or remove saved SSH Hub profiles (alias: remote)"},
		{"status", "Show Hub/local survival snapshot, fleet, alerts, and spend (--json)"},
		{"incidents", "List Hub incidents (--all, --node, --json; aliases: inc, alerts)"},
		{"vulns", "Inspect OSV.dev + CISA KEV vulnerabilities (--scan, --json; alias: cve)"},
		{"cron", "List cron jobs & systemd timers (--node, --suspicious, --json)"},
		{"clean [node]", "Run Smart Disk & Cache Hygiene analysis & safe cleanup (--yes)"},
		{"ask [node] <q>", "Ask the AI sentinel a read-only question about your host/fleet"},
		{"resolve <id>", "Approve & execute remediation for an incident (alias: approve)"},
		{"mute <id>", "Mute an incident on the connected Hub"},
		{"scan / hunt", "Trigger deterministic scan or AI threat hunt"},
		{"work [dur]", "Open a quiet deploy/maintenance window (default 30m)"},
		{"autonomy [on|off|status]", "Get or toggle Autonomous Sentinel Mode (aliases: auto)"},
		{"mode [eco|balanced|deep]", "Get or set AI coverage & depth mode (aliases: aimode)"},
		{"undo <id>", "Revert a journaled remediation action"},
	}
	for _, r := range remoteRows {
		fmt.Fprintf(rtw, "  %s\t%s\n", r[0], st.dim(r[1]))
	}
	_ = rtw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Linux Daemon Commands:")
	dtw := newTable(w)
	daemonRows := [][2]string{
		{"start", "Run daemon in configured role (solo, hub, or node)"},
		{"setup", "Configure vigil interactively or via flags (SQLite or PostgreSQL)"},
		{"migrate", "Run database schema migrations and print schema version"},
		{"doctor", "Verify host capabilities, config/key perms, DB, and integrations"},
		{"nodes", "Manage hub nodes: ls, re-pin [--all] --sha256, unquarantine, or set-cloud"},
		{"chain verify <id>", "Verify Ed25519 signatures and hash-chain integrity [--since-seq N]"},
		{"archive-chain <id>", "Export append-only event_chain rows to a verified JSONL archive"},
		{"deadman-revert <id>", "Execute Dead-Man's Switch auto-revert for an unconfirmed action"},
		{"token", "Print Web UI access token, URL, and SSH tunnel command"},
		{"healthcheck", "Role-aware liveness probe (API+DB for solo/hub; daemon+key for node)"},
		{"upd, update", "Check for or install the latest GitHub release (--check, --require-signature)"},
		{"version", "Print version, commit, and build date"},
	}
	for _, r := range daemonRows {
		fmt.Fprintf(dtw, "  %s\t%s\n", r[0], st.dim(r[1]))
	}
	_ = dtw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  -H, --hub <name>         Target saved remote SSH Hub (alias --remote)")
	fmt.Fprintln(w, "  -c, --config <path>      Local config file path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "      --log-level <lvl>    Structured log level: debug, info, warn, error (env VIGIL_LOG_LEVEL)")
	fmt.Fprintln(w, "      --log-format <fmt>   Structured log format: text, json (env VIGIL_LOG_FORMAT)")
}
