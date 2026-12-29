// Command vigil-execd is Vigil's minimal privileged execution and fanotify
// relay daemon. It listens exclusively on a local Unix domain socket, verifies
// every caller via Linux SO_PEERCRED, enforces a single PolicyGuard gate with
// strict lowercase JSON canonicalization, and executes only strictly allowlisted
// typed remediation actions.
//
// Zero HTTP, zero network listeners, zero LLM/Web/Telegram/Cloud/Store imports.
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

	"vigil/internal/config"
	"vigil/internal/execd"
	"vigil/internal/policy"
)

// Build metadata injected via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

type execdOptions struct {
	SocketPath  string
	ConfigPath  string
	AllowUID    int
	AllowUser   string
	AllowRoot   bool
	SocketGroup string
	Fanotify    bool
	LogLevel    string
	LogFormat   string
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
	return runExecd(ctx, opts)
}

func parseFlags(args []string, out io.Writer) (execdOptions, bool, error) {
	opts := execdOptions{
		SocketPath:  execd.DefaultSocketPath,
		ConfigPath:  "/etc/vigil/config.yaml",
		AllowUID:    -1,
		AllowUser:   "vigil",
		SocketGroup: "vigil",
		Fanotify:    true,
	}

	fs := flag.NewFlagSet("vigil-execd", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opts.SocketPath, "socket", opts.SocketPath, "Unix domain socket path")
	fs.StringVar(&opts.ConfigPath, "config", opts.ConfigPath, "Vigil YAML configuration path")
	fs.StringVar(&opts.ConfigPath, "c", opts.ConfigPath, "Vigil YAML configuration path (shorthand)")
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
		default:
			return opts, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
	}
	return opts, false, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vigil-execd [flags] | version")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Minimal privileged Unix-socket execution & fanotify relay daemon for Vigil.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --socket <path>        Unix domain socket path (default /run/vigil/execd.sock)")
	fmt.Fprintln(w, "  --config, -c <path>    Config YAML path (default /etc/vigil/config.yaml)")
	fmt.Fprintln(w, "  --allow-uid <uid>      Numeric peer UID allowed via SO_PEERCRED (overrides --allow-user)")
	fmt.Fprintln(w, "  --allow-user <name>    System user allowed via SO_PEERCRED (default vigil)")
	fmt.Fprintln(w, "  --allow-root           Explicitly permit UID 0 peers over SO_PEERCRED")
	fmt.Fprintln(w, "  --socket-group <name>  Group ownership for 0660 socket (default vigil)")
	fmt.Fprintln(w, "  --fanotify             Enable privileged fanotify canary watcher relay (default true)")
	fmt.Fprintln(w, "  --log-level <lvl>      Structured log level (debug, info, warn, error)")
	fmt.Fprintln(w, "  --log-format <fmt>     Structured log format (text, json)")
	fmt.Fprintln(w, "  -v, --version          Print version and exit")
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
