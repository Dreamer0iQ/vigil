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
	"path/filepath"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"vigil/internal/app"
	"vigil/internal/config"
	"vigil/internal/core"
)

const defaultHubDataDir = "/var/lib/vigil-hub"

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type hubOptions struct {
	ConfigPath  string
	ExecdSocket string
	AllowSolo   bool
	LogLevel    string
	LogFormat   string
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
	opts := hubOptions{
		ExecdSocket: strings.TrimSpace(os.Getenv("VIGIL_EXECD_SOCKET")),
	}
	fs := flag.NewFlagSet("vigil-hub", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.ConfigPath, "config", "", "Vigil YAML configuration path (default /etc/vigil/config.yaml)")
	fs.StringVar(&opts.ConfigPath, "c", "", "Vigil YAML configuration path (shorthand)")
	fs.StringVar(&opts.ExecdSocket, "execd-socket", opts.ExecdSocket, "Unix socket path for vigil-execd local privileged action delegation (env VIGIL_EXECD_SOCKET)")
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
	fmt.Fprintln(w, "  --config, -c <path>      Config YAML path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "  --execd-socket <path>    Delegate local privileged actions to vigil-execd socket (env VIGIL_EXECD_SOCKET)")
	fmt.Fprintln(w, "  --allow-solo             Permit running config with role=solo")
	fmt.Fprintln(w, "  --log-level <lvl>        Structured log level (debug, info, warn, error)")
	fmt.Fprintln(w, "  --log-format <fmt>       Structured log format (text, json)")
	fmt.Fprintln(w, "  -v, --version            Print version and exit")
}

func yamlHasExplicitDataDir(path string) bool {
	// #nosec G304 -- config path resolved from operator CLI/env or standard vigil path
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return false
	}
	var raw struct {
		DataDir *string `yaml:"data_dir"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return false
	}
	return raw.DataDir != nil && strings.TrimSpace(*raw.DataDir) != ""
}

func loadHubConfig(cfgPath string) (*config.Config, bool, error) {
	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(cfg.DataDir) == "" || !exists || !yamlHasExplicitDataDir(cfgPath) {
		cfg.DataDir = defaultHubDataDir
	}
	statePath := filepath.Join(filepath.Clean(cfg.DataDir), config.HubRuntimeStateFilename)
	if _, sErr := config.ApplyHubRuntimeState(statePath, cfg); sErr != nil {
		return nil, exists, fmt.Errorf("apply hub runtime state %s: %w", statePath, sErr)
	}
	return cfg, exists, nil
}

func applyHubRole(cfg *config.Config, allowSolo bool) error {
	if cfg == nil {
		return errors.New("config is required")
	}
	switch cfg.Role {
	case core.RoleNode:
		return errors.New("config specifies role=node; run vigil-agent on monitored nodes instead of vigil-hub")
	case core.RoleSolo:
		if !allowSolo {
			slog.Info("overriding role=solo to role=hub for dedicated vigil-hub control-plane binary")
			cfg.Role = core.RoleHub
		}
	case "", core.RoleHub:
		cfg.Role = core.RoleHub
	}
	return nil
}

func buildHubRunOptions(opts hubOptions, cfg *config.Config) app.RunOptions {
	runOpts := app.RunOptions{
		ExecdSocket: strings.TrimSpace(opts.ExecdSocket),
	}
	if cfg != nil && strings.TrimSpace(cfg.DataDir) != "" {
		runOpts.HubStatePath = filepath.Join(filepath.Clean(cfg.DataDir), config.HubRuntimeStateFilename)
	}
	return runOpts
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
