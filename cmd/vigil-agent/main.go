// Command vigil-agent is Vigil's dedicated lean Linux node daemon.
// It runs local security/survival collectors, local WAL event spooling, and
// the outbound-only Ed25519 Hub WebSocket client. When --execd-socket is set,
// vigil-agent runs fully unprivileged (User=vigil) and delegates privileged
// remediation actions and kernel fanotify MAYDAY events over a Unix domain
// socket to vigil-execd.
//
// Zero Web UI, Telegram, LLM, Agent, Cloud, TUI, Store, or internal/app imports.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type agentOptions struct {
	ConfigPath  string
	ExecdSocket string
	LogLevel    string
	LogFormat   string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vigil-agent: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch strings.TrimSpace(args[0]) {
		case "version", "-v", "--version":
			fmt.Fprintf(stdout, "vigil-agent %s (%s, %s)\n", Version, Commit, BuildDate)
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
	return runAgentDaemon(ctx, opts)
}

func parseFlags(args []string, out io.Writer) (agentOptions, bool, error) {
	opts := agentOptions{
		ExecdSocket: strings.TrimSpace(os.Getenv("VIGIL_EXECD_SOCKET")),
	}
	fs := flag.NewFlagSet("vigil-agent", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.ConfigPath, "config", "", "Vigil YAML configuration path (default /etc/vigil/config.yaml)")
	fs.StringVar(&opts.ConfigPath, "c", "", "Vigil YAML configuration path (shorthand)")
	fs.StringVar(&opts.ExecdSocket, "execd-socket", opts.ExecdSocket, "Unix socket path for vigil-execd privilege-separated action delegation (env VIGIL_EXECD_SOCKET)")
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
		fmt.Fprintf(out, "vigil-agent %s (%s, %s)\n", Version, Commit, BuildDate)
		return opts, true, nil
	}
	if fs.NArg() > 0 {
		if fs.Arg(0) == "version" {
			fmt.Fprintf(out, "vigil-agent %s (%s, %s)\n", Version, Commit, BuildDate)
			return opts, true, nil
		}
		return opts, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return opts, false, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vigil-agent [start] [flags] | version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Lean Linux node sentinel (collectors, local WAL spool, outbound Hub WS, optional vigil-execd delegation).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --config, -c <path>      Config YAML path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "  --execd-socket <path>    Delegate privileged actions & fanotify relay to vigil-execd socket")
	fmt.Fprintln(w, "  --log-level <lvl>        Structured log level (debug, info, warn, error)")
	fmt.Fprintln(w, "  --log-format <fmt>       Structured log format (text, json)")
	fmt.Fprintln(w, "  -v, --version            Print version and exit")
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
