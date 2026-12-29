// Command vigil-hub is Vigil's dedicated unprivileged control-plane binary.
// It hosts the Hub WebSocket server, Web UI, Telegram bot, LLM agent engine,
// PostgreSQL/SQLite store, and cloud kill-switch without requiring root
// privileges or kernel fanotify capabilities.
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

type hubOptions struct {
	ConfigPath string
	AllowSolo  bool
	LogLevel   string
	LogFormat  string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vigil-hub: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch strings.TrimSpace(args[0]) {
		case "version", "-v", "--version":
			fmt.Fprintf(stdout, "vigil-hub %s (%s, %s)\n", Version, Commit, BuildDate)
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
	return runHubDaemon(ctx, opts)
}

func parseFlags(args []string, out io.Writer) (hubOptions, bool, error) {
	var opts hubOptions
	fs := flag.NewFlagSet("vigil-hub", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.ConfigPath, "config", "", "Vigil YAML configuration path (default /etc/vigil/config.yaml)")
	fs.StringVar(&opts.ConfigPath, "c", "", "Vigil YAML configuration path (shorthand)")
	fs.BoolVar(&opts.AllowSolo, "allow-solo", false, "Allow running when config.yaml has role=solo")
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
		fmt.Fprintf(out, "vigil-hub %s (%s, %s)\n", Version, Commit, BuildDate)
		return opts, true, nil
	}
	if fs.NArg() > 0 {
		if fs.Arg(0) == "version" {
			fmt.Fprintf(out, "vigil-hub %s (%s, %s)\n", Version, Commit, BuildDate)
			return opts, true, nil
		}
		return opts, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return opts, false, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vigil-hub [start] [flags] | version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Unprivileged Vigil Hub control-plane daemon (Web UI, Telegram, LLM, Hub WS, Store, Cloud).")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --config, -c <path>   Config YAML path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "  --allow-solo          Permit running config with role=solo")
	fmt.Fprintln(w, "  --log-level <lvl>     Structured log level (debug, info, warn, error)")
	fmt.Fprintln(w, "  --log-format <fmt>    Structured log format (text, json)")
	fmt.Fprintln(w, "  -v, --version         Print version and exit")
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
