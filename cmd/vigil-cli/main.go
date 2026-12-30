// Command vigil-cli is Vigil's dedicated cross-platform laptop CLI and
// interactive Sentinel TUI binary (macOS, Linux, Windows). It manages remote
// Vigil Hubs exclusively over SSH key tunnels without bundling any daemon,
// collector, database store, web server, Telegram bot, LLM, cloud, or execd code.
package main

import (
	"fmt"
	"os"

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
		AppName:    "vigil-cli",
		BinaryName: "vigil-cli",
		Version:    Version,
		Commit:     Commit,
		BuildDate:  BuildDate,
	})
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		st := cli.NewStylerForApp(os.Stderr, "vigil-cli")
		st.Fail(os.Stderr, "%s", tui.SanitizeTerminalText(err.Error(), false))
		os.Exit(1)
	}
}

func run(args []string) error {
	gf, rest, err := cli.ExtractGlobalFlags(args, false)
	if err != nil {
		return err
	}
	if err := cli.ConfigureLogger(gf.LogLevel, gf.LogFormat); err != nil {
		return err
	}

	app := cliApp()
	if len(rest) == 0 {
		if cli.IsInteractiveTTY() && (gf.Hub != "" || cli.HasAnyRemoteHub()) {
			return app.RunTUI(gf.Hub, nil)
		}
		printUsage(os.Stdout)
		return nil
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "ui", "tui", "dash", "top":
		return app.RunTUI(gf.Hub, cmdArgs)
	case "connect", "add", "pair":
		return app.RunConnect(cmdArgs)
	case "hubs", "remote":
		return app.RunHubs(cmdArgs)
	case "status", "ls":
		return app.RunRemoteStatus(gf.Hub, cmdArgs)
	case "incidents", "inc", "alerts":
		return app.RunRemoteIncidents(gf.Hub, cmdArgs)
	case "vulns", "cve":
		return app.RunRemoteVulns(gf.Hub, cmdArgs)
	case "cron", "crons", "timers":
		return app.RunRemoteCron(gf.Hub, cmdArgs)
	case "clean":
		return app.RunRemoteClean(gf.Hub, cmdArgs)
	case "ask":
		return app.RunRemoteAsk(gf.Hub, cmdArgs)
	case "approve", "resolve":
		return app.RunRemoteResolve(gf.Hub, cmdArgs)
	case "mute":
		return app.RunRemoteMute(gf.Hub, cmdArgs)
	case "scan":
		return app.RunRemoteScan(gf.Hub, cmdArgs)
	case "hunt":
		return app.RunRemoteHunt(gf.Hub, cmdArgs)
	case "work":
		return app.RunRemoteWork(gf.Hub, cmdArgs)
	case "autonomy", "auto", "autonomous":
		return app.RunRemoteAutonomy(gf.Hub, cmdArgs)
	case "mode", "aimode", "ai-mode":
		return app.RunRemoteAIMode(gf.Hub, cmdArgs)
	case "undo":
		return app.RunRemoteUndo(gf.Hub, cmdArgs)
	case "nodes":
		return app.RunRemoteNodes(gf.Hub, cmdArgs)
	case "upd", "update":
		return app.RunUpdate("", cmdArgs, nil, nil)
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

func printUsage(w *os.File) {
	st := cli.NewStylerForApp(w, "vigil-cli")
	st.Header(w, "cross-platform Sentinel TUI & SSH control client")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  vigil-cli [command] [flags]")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	rtw := cli.NewTable(w)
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
		fmt.Fprintf(rtw, "  %s\t%s\n", r[0], st.Dim(r[1]))
	}
	_ = rtw.Flush()

	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global flags:")
	fmt.Fprintln(w, "  -H, --hub <name>         Target saved remote SSH Hub (alias --remote)")
	fmt.Fprintln(w, "      --log-level <lvl>    Structured log level: debug, info, warn, error")
	fmt.Fprintln(w, "      --log-format <fmt>   Structured log format: text, json")
}
