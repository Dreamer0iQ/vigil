// Package cli implements the shared cross-platform remote CLI commands,
// Sentinel TUI backend/hub adapters, terminal styling, flag parsing, and
// self-update runner used by both vigil and vigil-cli.
//
// It intentionally imports zero daemon, collector, store, hub-server, web,
// telegram, agent, llm, cloud, execd, or app packages so vigil-cli remains
// portable across Linux, macOS, and Windows.
package cli

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// Metadata describes the invoking CLI binary and build metadata.
type Metadata struct {
	AppName    string
	BinaryName string
	Version    string
	Commit     string
	BuildDate  string
}

// EffectiveAppName returns the CLI display/command name, defaulting to "vigil".
func (m Metadata) EffectiveAppName() string {
	if s := strings.TrimSpace(m.AppName); s != "" {
		return s
	}
	if s := strings.TrimSpace(m.BinaryName); s != "" {
		return s
	}
	return "vigil"
}

// EffectiveBinaryName returns the release archive binary name, defaulting to "vigil".
func (m Metadata) EffectiveBinaryName() string {
	if s := strings.TrimSpace(m.BinaryName); s != "" {
		return s
	}
	if s := strings.TrimSpace(m.AppName); s != "" {
		return s
	}
	return "vigil"
}

// EffectiveVersion returns the build version, defaulting to "dev".
func (m Metadata) EffectiveVersion() string {
	if s := strings.TrimSpace(m.Version); s != "" {
		return s
	}
	return "dev"
}

// EffectiveCommit returns the build commit hash, defaulting to "none".
func (m Metadata) EffectiveCommit() string {
	if s := strings.TrimSpace(m.Commit); s != "" {
		return s
	}
	return "none"
}

// EffectiveBuildDate returns the build timestamp, defaulting to "unknown".
func (m Metadata) EffectiveBuildDate() string {
	if s := strings.TrimSpace(m.BuildDate); s != "" {
		return s
	}
	return "unknown"
}

// FormatVersionLine formats the canonical `version` output verified by self-checks.
func (m Metadata) FormatVersionLine() string {
	return fmt.Sprintf("%s %s %s (%s, %s)",
		GlyphBrand,
		m.EffectiveAppName(),
		m.EffectiveVersion(),
		m.EffectiveCommit(),
		m.EffectiveBuildDate(),
	)
}

// App binds CLI Metadata to shared remote, TUI, and self-update handlers.
type App struct {
	Meta Metadata
}

// New constructs an App for the given Metadata.
func New(meta Metadata) *App {
	return &App{Meta: meta}
}

// GlobalFlags holds parsed global flags extracted from CLI arguments.
type GlobalFlags struct {
	ConfigPath string
	Hub        string
	LogLevel   string
	LogFormat  string
}

// IsHelpFlag reports whether arg is a standard help flag (-h, --help, -help).
func IsHelpFlag(arg string) bool {
	switch strings.TrimSpace(arg) {
	case "-h", "--help", "-help":
		return true
	default:
		return false
	}
}

// ParseLogLevel parses a log level string into slog.Level.
func ParseLogLevel(raw string) (slog.Level, error) {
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

// ParseLogFormat parses a structured log format ("text" or "json").
func ParseLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	default:
		return "", fmt.Errorf("invalid log format %q (expected text or json)", raw)
	}
}

// NewLogHandler constructs a text or JSON slog handler writing to w.
func NewLogHandler(w io.Writer, lvl slog.Level, format string) slog.Handler {
	opts := &slog.HandlerOptions{Level: lvl}
	if format == "json" {
		return slog.NewJSONHandler(w, opts)
	}
	return slog.NewTextHandler(w, opts)
}

// ConfigureLogger configures slog's default logger from CLI flags or env vars.
func ConfigureLogger(flagLevel, flagFormat string) error {
	rawLevel := strings.TrimSpace(flagLevel)
	if rawLevel == "" {
		rawLevel = strings.TrimSpace(os.Getenv("VIGIL_LOG_LEVEL"))
	}
	lvl, err := ParseLogLevel(rawLevel)
	if err != nil {
		return err
	}
	rawFormat := strings.TrimSpace(flagFormat)
	if rawFormat == "" {
		rawFormat = strings.TrimSpace(os.Getenv("VIGIL_LOG_FORMAT"))
	}
	format, err := ParseLogFormat(rawFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(NewLogHandler(os.Stderr, lvl, format)))
	return nil
}

// DetectPrimaryCommand identifies the first positional subcommand name in args
// before any "--" delimiter, skipping known value-taking global flags.
func DetectPrimaryCommand(args []string, allowConfig bool) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return ""
		}
		switch a {
		case "-H", "--remote", "--hub", "--log-level", "--log-format":
			i++
			continue
		case "--config", "-c":
			if allowConfig {
				i++
				continue
			}
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

// ExtractGlobalFlags extracts -H/--remote/--hub, --log-level, --log-format (and
// --config/-c when allowConfig is true) regardless of whether they precede or
// follow the subcommand. It stops extracting at "--", stops once positional
// prompt args begin for "ask", and preserves "--hub" for "setup" when allowConfig
// is enabled.
func ExtractGlobalFlags(args []string, allowConfig bool) (GlobalFlags, []string, error) {
	primaryCmd := DetectPrimaryCommand(args, allowConfig)
	isSetupCmd := allowConfig && primaryCmd == "setup"
	isAskCmd := primaryCmd == "ask"

	var gf GlobalFlags
	out := make([]string, 0, len(args))
	var deferredSetupHub []string
	seenSubcommand := false
	inAskPrompt := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || inAskPrompt {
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
		case allowConfig && (a == "--config" || a == "-c"):
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return gf, nil, fmt.Errorf("flag %s requires a config file path", a)
			}
			gf.ConfigPath = args[i+1]
			i++
		case allowConfig && strings.HasPrefix(a, "--config="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--config="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag --config requires a non-empty config file path")
			}
			gf.ConfigPath = val
		case allowConfig && strings.HasPrefix(a, "-c="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-c="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag -c requires a non-empty config file path")
			}
			gf.ConfigPath = val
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
				return gf, nil, fmt.Errorf("flag %s requires a hub profile name", a)
			}
			gf.Hub = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "-H="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "-H="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag -H requires a non-empty hub profile name")
			}
			gf.Hub = val
		case strings.HasPrefix(a, "--remote="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--remote="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag --remote requires a non-empty hub profile name")
			}
			gf.Hub = val
		case strings.HasPrefix(a, "--hub=") && !isSetupCmd:
			val := strings.TrimSpace(strings.TrimPrefix(a, "--hub="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag --hub requires a non-empty hub profile name")
			}
			gf.Hub = val
		case a == "--log-level":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return gf, nil, fmt.Errorf("flag --log-level requires a level (debug, info, warn, error)")
			}
			gf.LogLevel = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-level="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-level="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag --log-level requires a non-empty level (debug, info, warn, error)")
			}
			gf.LogLevel = val
		case a == "--log-format":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				return gf, nil, fmt.Errorf("flag --log-format requires a format (text or json)")
			}
			gf.LogFormat = args[i+1]
			i++
		case strings.HasPrefix(a, "--log-format="):
			val := strings.TrimSpace(strings.TrimPrefix(a, "--log-format="))
			if val == "" {
				return gf, nil, fmt.Errorf("flag --log-format requires a non-empty format (text or json)")
			}
			gf.LogFormat = val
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
	return gf, out, nil
}

// ParseAutonomyArgs parses optional [status|on|off] arguments for autonomy.
func ParseAutonomyArgs(appName string, args []string) (action string, helped bool, err error) {
	app := strings.TrimSpace(appName)
	if app == "" {
		app = "vigil"
	}
	if len(args) == 0 {
		return "status", false, nil
	}
	for _, a := range args {
		if IsHelpFlag(a) {
			fmt.Fprintf(os.Stdout, "Usage: %s autonomy [on|off|status]   (aliases: auto, autonomous)\n", app)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Inspect or toggle opt-in Autonomous Sentinel Mode on the connected Vigil Hub or local daemon.")
			return "", true, nil
		}
	}
	if len(args) > 1 {
		return "", false, fmt.Errorf("unexpected extra argument %q (usage: %s autonomy [on|off|status])", args[1], app)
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

// ParseAIModeArgs parses optional [status|eco|balanced|deep] arguments for mode.
func ParseAIModeArgs(appName string, args []string) (mode string, helped bool, err error) {
	app := strings.TrimSpace(appName)
	if app == "" {
		app = "vigil"
	}
	if len(args) == 0 {
		return "status", false, nil
	}
	for _, a := range args {
		if IsHelpFlag(a) {
			fmt.Fprintf(os.Stdout, "Usage: %s mode [eco|balanced|deep|status]   (aliases: aimode, ai-mode)\n", app)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Inspect or change LLM coverage & depth mode on the connected Vigil Hub or local daemon.")
			fmt.Fprintln(os.Stdout, "  eco       Minimal spend (routine noise & simple resolves on $0 Tier-0; Protected Core + Clean AI always active)")
			fmt.Fprintln(os.Stdout, "  balanced  Optimal balance (LLM on real outages/vulns/incidents without excessive thinking tokens on routine)")
			fmt.Fprintln(os.Stdout, "  deep      Full LLM triage, verification, and deep thinking across all eligible events")
			return "", true, nil
		}
	}
	if len(args) > 1 {
		return "", false, fmt.Errorf("unexpected extra argument %q (usage: %s mode [eco|balanced|deep|status])", args[1], app)
	}
	arg := strings.ToLower(strings.TrimSpace(args[0]))
	switch arg {
	case "status", "eco", "balanced", "deep":
		return arg, false, nil
	default:
		return "", false, fmt.Errorf("invalid argument %q (expected eco, balanced, deep, or status)", args[0])
	}
}
