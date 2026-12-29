// Command vigil-cli is Vigil's dedicated cross-platform laptop CLI and
// interactive Sentinel TUI binary (macOS, Linux, Windows). It manages remote
// Vigil Hubs exclusively over SSH key tunnels without bundling any daemon,
// collector, database store, web server, Telegram bot, LLM, cloud, or execd code.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"vigil/internal/tui"
	"vigil/internal/updater"
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type platformUpdateInfo struct{}

func preparePlatformUpdate(string) platformUpdateInfo {
	return platformUpdateInfo{}
}

func finalizePlatformUpdate(
	_ context.Context,
	_ io.Writer,
	_ io.Writer,
	_ platformUpdateInfo,
	targetPath, backupPath, _ string,
	_ updateFlags,
) error {
	if backupPath != "" {
		_ = os.Remove(backupPath)
	}
	updater.CleanStaleBackups(targetPath)
	return nil
}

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
	opts := &slog.HandlerOptions{Level: lvl}
	if format == "json" {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, opts)))
	} else {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, opts)))
	}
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
	hubFlag, logLevelFlag, logFormatFlag, rest, err := extractGlobalFlags(args)
	if err != nil {
		return err
	}
	if err := configureLogger(logLevelFlag, logFormatFlag); err != nil {
		return err
	}

	if len(rest) == 0 {
		if isInteractiveTTY() && (hubFlag != "" || hasAnyRemoteHub()) {
			return runTUI(hubFlag, nil)
		}
		printUsage(os.Stdout)
		return nil
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "ui", "tui", "dash", "top":
		return runTUI(hubFlag, cmdArgs)
	case "connect", "add", "pair":
		return runConnect(cmdArgs)
	case "hubs", "remote":
		return runHubs(cmdArgs)
	case "status", "ls":
		return runRemoteStatus(hubFlag, cmdArgs)
	case "incidents", "inc", "alerts":
		return runRemoteIncidents(hubFlag, cmdArgs)
	case "vulns", "cve":
		return runRemoteVulns(hubFlag, cmdArgs)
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
	case "scan":
		return runRemoteScan(hubFlag, cmdArgs)
	case "hunt":
		return runRemoteHunt(hubFlag, cmdArgs)
	case "work":
		return runRemoteWork(hubFlag, cmdArgs)
	case "autonomy", "auto", "autonomous":
		return runRemoteAutonomy(hubFlag, cmdArgs)
	case "mode", "aimode", "ai-mode":
		return runRemoteAIMode(hubFlag, cmdArgs)
	case "undo":
		return runRemoteUndo(hubFlag, cmdArgs)
	case "nodes":
		return runRemoteNodes(hubFlag, cmdArgs)
	case "upd", "update":
		return runUpdate("", cmdArgs)
	case "version", "-v", "--version":
		fmt.Printf("%s vigil-cli %s (%s, %s)\n", glyphBrand, Version, Commit, BuildDate)
		return nil
	case "help", "-h", "--help":
		printUsage(os.Stdout)
		return nil
	default:
		printUsage(os.Stderr)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func detectPrimaryCommand(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		switch a {
		case "-H", "--remote", "--hub", "--log-level", "--log-format":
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

func parseAutonomyArgs(args []string) (action string, helped bool, err error) {
	if len(args) == 0 {
		return "status", false, nil
	}
	for _, a := range args {
		if isHelpFlag(a) {
			fmt.Fprintln(os.Stdout, "Usage: vigil-cli autonomy [on|off|status]   (aliases: auto, autonomous)")
			return "", true, nil
		}
	}
	if len(args) > 1 {
		return "", false, fmt.Errorf("unexpected extra argument %q (usage: vigil-cli autonomy [on|off|status])", args[1])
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

func parseAIModeArgs(args []string) (mode string, helped bool, err error) {
	if len(args) == 0 {
		return "status", false, nil
	}
	for _, a := range args {
		if isHelpFlag(a) {
			fmt.Fprintln(os.Stdout, "Usage: vigil-cli mode [eco|balanced|deep|status]   (aliases: aimode, ai-mode)")
			return "", true, nil
		}
	}
	if len(args) > 1 {
		return "", false, fmt.Errorf("unexpected extra argument %q (usage: vigil-cli mode [eco|balanced|deep|status])", args[1])
	}
	arg := strings.ToLower(strings.TrimSpace(args[0]))
	switch arg {
	case "status", "eco", "balanced", "deep":
		return arg, false, nil
	default:
		return "", false, fmt.Errorf("invalid argument %q (expected eco, balanced, deep, or status)", args[0])
	}
}

func extractGlobalFlags(args []string) (hubFlag, logLevel, logFormat string, rest []string, err error) {
	isAskCmd := detectPrimaryCommand(args) == "ask"
	out := make([]string, 0, len(args))
	seenSubcommand := false
	inAskPrompt := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || inAskPrompt {
			out = append(out, args[i:]...)
			break
		}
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
		case a == "-H" || a == "--remote" || a == "--hub":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", nil, fmt.Errorf("flag %s requires a hub profile name", a)
			}
			hubFlag = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "-H="):
			hubFlag = strings.TrimSpace(strings.TrimPrefix(a, "-H="))
		case strings.HasPrefix(a, "--remote="):
			hubFlag = strings.TrimSpace(strings.TrimPrefix(a, "--remote="))
		case strings.HasPrefix(a, "--hub="):
			hubFlag = strings.TrimSpace(strings.TrimPrefix(a, "--hub="))
		case a == "--log-level":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", nil, fmt.Errorf("flag --log-level requires a level (debug, info, warn, error)")
			}
			logLevel = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-level="):
			logLevel = strings.TrimSpace(strings.TrimPrefix(a, "--log-level="))
		case a == "--log-format":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return "", "", "", nil, fmt.Errorf("flag --log-format requires a format (text or json)")
			}
			logFormat = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-format="):
			logFormat = strings.TrimSpace(strings.TrimPrefix(a, "--log-format="))
		default:
			out = append(out, a)
			if !seenSubcommand && !strings.HasPrefix(a, "-") {
				seenSubcommand = true
			} else if isAskCmd && seenSubcommand && !strings.HasPrefix(a, "-") {
				inAskPrompt = true
			}
		}
	}
	return hubFlag, logLevel, logFormat, out, nil
}

func printUsage(w *os.File) {
	st := newStyler(w)
	st.header(w, "cross-platform Sentinel TUI & SSH control client")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  vigil-cli [command] [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	rtw := newTable(w)
	rows := [][2]string{
		{"ui [tab]", "Launch interactive Sentinel TUI (aliases: tui, dash, top)"},
		{"connect [target]", "Pair a remote Linux Hub over SSH key (aliases: add, pair)"},
		{"hubs [ls|use|rm]", "List, switch, or remove saved SSH Hub profiles (alias: remote)"},
		{"status", "Show remote Hub survival snapshot, fleet, alerts, and spend (--json)"},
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
		{"nodes", "List fleet nodes from connected Hub"},
		{"upd, update", "Check for or install prebuilt releases (--check, --require-signature)"},
		{"version", "Print version, commit, and build date"},
	}
	for _, r := range rows {
		fmt.Fprintf(rtw, "  %s\t%s\n", r[0], st.dim(r[1]))
	}
	_ = rtw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  -H, --hub <name>         Target saved remote SSH Hub (alias --remote)")
	fmt.Fprintln(w, "      --log-level <lvl>    Structured log level: debug, info, warn, error")
	fmt.Fprintln(w, "      --log-format <fmt>   Structured log format: text, json")
}
