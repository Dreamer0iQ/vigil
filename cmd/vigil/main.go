// Command vigil is the single-binary AI-assisted Linux security, survival,
// and intrusion witness daemon.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"

	"vigil/internal/cli"
	"vigil/internal/tui"
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

func cliApp() *cli.App {
	return cli.New(cli.Metadata{
		AppName:    "vigil",
		BinaryName: "vigil",
		Version:    Version,
		Commit:     Commit,
		BuildDate:  BuildDate,
	})
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		st := cli.NewStyler(os.Stderr)
		st.Fail(os.Stderr, "%s", tui.SanitizeTerminalText(err.Error(), false))
		os.Exit(1)
	}
}

var isHelpFlag = cli.IsHelpFlag

func parseAutonomyArgs(args []string) (action string, helped bool, err error) {
	return cli.ParseAutonomyArgs("vigil", args)
}

func parseAIModeArgs(args []string) (mode string, helped bool, err error) {
	return cli.ParseAIModeArgs("vigil", args)
}

func extractGlobalFlags(args []string) (cfgPath, hubFlag, logLevel, logFormat string, rest []string, err error) {
	gf, rest, err := cli.ExtractGlobalFlags(args, true)
	return gf.ConfigPath, gf.Hub, gf.LogLevel, gf.LogFormat, rest, err
}

func runUpdate(cfgPath string, args []string) error {
	return cliApp().RunUpdate(
		cfgPath,
		args,
		func(p string) any { return preparePlatformUpdate(p) },
		func(ctx context.Context, stdout, stderr io.Writer, info any, targetPath, backupPath, binSHA256 string, opts cli.UpdateFlags) error {
			platInfo, _ := info.(platformUpdateInfo)
			return finalizePlatformUpdate(ctx, stdout, stderr, platInfo, targetPath, backupPath, binSHA256, opts)
		},
	)
}

func run(args []string) error {
	cfgFlag, hubFlag, logLevelFlag, logFormatFlag, rest, err := extractGlobalFlags(args)
	if err != nil {
		return err
	}
	if err := cli.ConfigureLogger(logLevelFlag, logFormatFlag); err != nil {
		return err
	}

	app := cliApp()
	cfgPath := resolveConfigPath(cfgFlag)
	if len(rest) == 0 {
		if cli.IsInteractiveTTY() && (hubFlag != "" || runtime.GOOS != "linux" || (!hasLocalConfig(cfgPath) && cli.HasAnyRemoteHub())) {
			return app.RunTUI(hubFlag, nil)
		}
		printUsage(os.Stdout)
		return nil
	}

	cmd := rest[0]
	cmdArgs := rest[1:]
	useRemote := cli.ShouldUseRemote(hubFlag, cfgFlag, cfgPath, hasLocalConfig)

	switch cmd {
	// Interactive Sentinel TUI & SSH Hub management
	case "ui", "tui", "dash", "top":
		return app.RunTUI(hubFlag, cmdArgs)
	case "connect", "add", "pair":
		return app.RunConnect(cmdArgs)
	case "hubs", "remote":
		return app.RunHubs(cmdArgs)

	// Client-first remote commands
	case "incidents", "inc", "alerts":
		return app.RunRemoteIncidents(hubFlag, cmdArgs)
	case "cron", "crons", "timers":
		return app.RunRemoteCron(hubFlag, cmdArgs)
	case "clean":
		return app.RunRemoteClean(hubFlag, cmdArgs)
	case "ask":
		return app.RunRemoteAsk(hubFlag, cmdArgs)
	case "approve", "resolve":
		return app.RunRemoteResolve(hubFlag, cmdArgs)
	case "mute":
		return app.RunRemoteMute(hubFlag, cmdArgs)

	// Dual-mode commands (remote SSH Hub when client/remote active, else local Linux daemon)
	case "status", "ls":
		if useRemote {
			return app.RunRemoteStatus(hubFlag, cmdArgs)
		}
		return dispatchLocalStatus(cfgPath, cmdArgs)
	case "vulns", "cve":
		if useRemote {
			return app.RunRemoteVulns(hubFlag, cmdArgs)
		}
		if handled, err := checkNoArgsSubcommand("vulns", "Inventory packages/binaries and check OSV.dev + CISA KEV.", cmdArgs); handled {
			return err
		}
		return dispatchLocalVulns(cfgPath)
	case "scan":
		if useRemote {
			return app.RunRemoteScan(hubFlag, cmdArgs)
		}
		if handled, err := checkNoArgsSubcommand("scan", "Run immediate deterministic security & survival scan.", cmdArgs); handled {
			return err
		}
		return dispatchLocalScan(cfgPath)
	case "hunt":
		if useRemote {
			return app.RunRemoteHunt(hubFlag, cmdArgs)
		}
		if handled, err := checkNoArgsSubcommand("hunt", "Run AI threat hunt (or deterministic summary).", cmdArgs); handled {
			return err
		}
		return dispatchLocalHunt(cfgPath)
	case "work":
		if useRemote {
			return app.RunRemoteWork(hubFlag, cmdArgs)
		}
		return dispatchLocalWork(cfgPath, cmdArgs)
	case "autonomy", "auto", "autonomous":
		if useRemote {
			return app.RunRemoteAutonomy(hubFlag, cmdArgs)
		}
		return dispatchLocalAutonomy(cfgPath, cmdArgs)
	case "mode", "aimode", "ai-mode":
		if useRemote {
			return app.RunRemoteAIMode(hubFlag, cmdArgs)
		}
		return dispatchLocalAIMode(cfgPath, cmdArgs)
	case "undo":
		if useRemote {
			return app.RunRemoteUndo(hubFlag, cmdArgs)
		}
		return dispatchLocalUndo(cfgPath, cmdArgs)
	case "nodes":
		if useRemote {
			return app.RunRemoteNodes(hubFlag, cmdArgs)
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
		fmt.Println(app.Meta.FormatVersionLine())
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

func printUsage(w *os.File) {
	st := cli.NewStyler(w)
	st.Header(w, "autonomous Linux survival & security sentinel")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  vigil [command] [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Laptop TUI & SSH Control (macOS / Linux / Windows):")
	rtw := cli.NewTable(w)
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
		fmt.Fprintf(rtw, "  %s\t%s\n", r[0], st.Dim(r[1]))
	}
	_ = rtw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Linux Daemon Commands:")
	dtw := cli.NewTable(w)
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
		fmt.Fprintf(dtw, "  %s\t%s\n", r[0], st.Dim(r[1]))
	}
	_ = dtw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  -H, --hub <name>         Target saved remote SSH Hub (alias --remote)")
	fmt.Fprintln(w, "  -c, --config <path>      Local config file path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "      --log-level <lvl>    Structured log level: debug, info, warn, error (env VIGIL_LOG_LEVEL)")
	fmt.Fprintln(w, "      --log-format <fmt>   Structured log format: text, json (env VIGIL_LOG_FORMAT)")
}
