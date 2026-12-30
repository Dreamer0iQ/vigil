package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"vigil/internal/core"
	"vigil/internal/remote"
	"vigil/internal/tui"
	"vigil/internal/updater"
)

// Overridable in tests for hermetic SSH / terminal control.
var (
	DefaultRemoteDialOpts = func() remote.DialOptions { return remote.DialOptions{} }
	IsInteractiveTTYFn    = func() bool {
		inFD, okIn := fdToInt(os.Stdin.Fd())
		outFD, okOut := fdToInt(os.Stdout.Fd())
		if !okIn || !okOut {
			return false
		}
		return term.IsTerminal(inFD) && term.IsTerminal(outFD)
	}
)

func fdToInt(fd uintptr) (int, bool) {
	if fd > math.MaxInt {
		return 0, false
	}
	return int(fd), true
}

// IsInteractiveTTY reports whether both stdin and stdout are interactive terminals.
func IsInteractiveTTY() bool {
	if IsInteractiveTTYFn != nil {
		return IsInteractiveTTYFn()
	}
	return false
}

// IsStdinTerminal reports whether stdin is attached to a terminal.
func IsStdinTerminal() bool {
	fd, ok := fdToInt(os.Stdin.Fd())
	if !ok {
		return false
	}
	return term.IsTerminal(fd)
}

// HasAnyRemoteHub reports whether at least one remote Hub profile is saved.
func HasAnyRemoteHub() bool {
	cfg, err := remote.LoadRemotes("")
	if err != nil || cfg == nil {
		return false
	}
	return len(cfg.Remotes) > 0
}

// HasActiveRemoteHub reports whether an active/resolvable remote Hub profile exists.
func HasActiveRemoteHub() bool {
	cfg, err := remote.LoadRemotes("")
	if err != nil || cfg == nil || len(cfg.Remotes) == 0 {
		return false
	}
	_, err = cfg.Resolve("")
	return err == nil
}

// ShouldUseRemote determines whether a dual-mode subcommand should route over SSH
// to a remote Hub rather than running against the local Linux host.
func ShouldUseRemote(hubFlag, cfgFlag, cfgPath string, hasLocalConfigFn func(string) bool) bool {
	if strings.TrimSpace(hubFlag) != "" {
		return true
	}
	if strings.TrimSpace(cfgFlag) != "" {
		return false
	}
	if runtime.GOOS != "linux" {
		return true
	}
	hasLocal := false
	if hasLocalConfigFn != nil {
		hasLocal = hasLocalConfigFn(cfgPath)
	}
	return !hasLocal && HasActiveRemoteHub()
}

func (a *App) styler(w *os.File) Styler {
	return NewStylerForApp(w, a.Meta.EffectiveAppName())
}

func buildInteractiveDialOpts(acceptNewHostKey bool) remote.DialOptions {
	opts := DefaultRemoteDialOpts()
	if opts.PassphraseFn == nil && IsStdinTerminal() {
		opts.PassphraseFn = promptSSHPassphrase
	}
	if opts.TrustHostKeyFn == nil {
		if acceptNewHostKey {
			opts.TrustHostKeyFn = func(host, keyType, fp string) (bool, error) {
				st := NewStyler(os.Stderr)
				st.Info(os.Stderr, "accepting new SSH host key for %s (%s %s)", CleanTerm(host), CleanTerm(keyType), CleanTerm(fp))
				return true, nil
			}
		} else if IsStdinTerminal() {
			opts.TrustHostKeyFn = promptTrustHostKey
		}
	}
	return opts
}

func buildTUIDialOpts() remote.DialOptions {
	// Inside Bubble Tea's alt-screen UI, interactive stdin callbacks cannot run directly.
	return DefaultRemoteDialOpts()
}

func promptSSHPassphrase(keyPath string) (string, error) {
	fmt.Fprintf(os.Stderr, "SSH key passphrase for %s: ", CleanTerm(keyPath))
	return readSecretLine()
}

func promptManualHubToken(remoteURL string) (string, error) {
	st := NewStyler(os.Stderr)
	st.Warn(os.Stderr, "could not fetch token via 'sudo -n vigil token' (run 'sudo vigil token' on the Hub)")
	fmt.Fprintf(os.Stderr, "Hub access token (%s): ", CleanTerm(remoteURL))
	return readSecretLine()
}

func readSecretLine() (string, error) {
	if fd, ok := fdToInt(os.Stdin.Fd()); ok && term.IsTerminal(fd) {
		raw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func promptTrustHostKey(host, keyType, fp string) (bool, error) {
	st := NewStyler(os.Stderr)
	st.Warn(os.Stderr, "unknown SSH host key for %s", CleanTerm(host))
	fmt.Fprintf(os.Stderr, "  Key type:    %s\n", CleanTerm(keyType))
	fmt.Fprintf(os.Stderr, "  Fingerprint: %s\n", CleanTerm(fp))
	fmt.Fprintf(os.Stderr, "  Trust and append to ~/.ssh/known_hosts? [y/N]: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

// PromptYesNo displays prompt on stdout and reads a y/n confirmation line.
func PromptYesNo(prompt string, defaultYes bool) bool {
	fmt.Fprint(os.Stdout, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	if ans == "" {
		return defaultYes
	}
	return ans == "y" || ans == "yes"
}

// OpenRemoteClient loads saved remotes, resolves hubFlag, and opens an SSH-tunneled API client.
func (a *App) OpenRemoteClient(ctx context.Context, hubFlag string) (*remote.Client, *remote.RemoteProfile, error) {
	appName := a.Meta.EffectiveAppName()
	cfg, err := remote.LoadRemotes("")
	if err != nil {
		return nil, nil, err
	}
	prof, err := cfg.Resolve(hubFlag)
	if err != nil {
		if errors.Is(err, remote.ErrNoActiveProfile) {
			return nil, nil, fmt.Errorf("no remote Hub configured; run '%s connect' to pair a Linux Hub over SSH key", appName)
		}
		return nil, nil, err
	}
	cli, err := remote.NewClient(ctx, *prof, buildInteractiveDialOpts(false))
	if err != nil {
		return nil, nil, err
	}
	return cli, prof, nil
}

// ParseInitialTab parses an optional initial TUI tab name.
func ParseInitialTab(raw string) (tui.Tab, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "overview", "ov", "fleet", "nodes":
		return tui.TabOverview, nil
	case "incidents", "inc", "alerts", "alert":
		return tui.TabIncidents, nil
	case "vulns", "vuln", "cve", "cves":
		return tui.TabVulns, nil
	case "clean", "cleanup", "disk":
		return tui.TabCleanup, nil
	case "ask", "ai", "chat":
		return tui.TabAsk, nil
	case "cron", "crons", "timer", "timers":
		return tui.TabCron, nil
	default:
		return tui.TabOverview, fmt.Errorf("unknown tab %q (expected overview, incidents, vulns, clean, ask, or cron)", raw)
	}
}

// RunTUI launches the interactive Sentinel Bubble Tea interface over SSH.
func (a *App) RunTUI(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	ver := a.Meta.EffectiveVersion()
	var tabArg string
	for _, aArg := range args {
		if IsHelpFlag(aArg) {
			fmt.Fprintf(os.Stdout, "Usage: %s ui [overview|incidents|vulns|clean|ask|cron]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Launch the interactive Sentinel TUI over SSH key-only transport.")
			fmt.Fprintf(os.Stdout, "Aliases: %s tui, %s dash, %s top\n", appName, appName, appName)
			return nil
		}
		if strings.HasPrefix(aArg, "-") {
			return fmt.Errorf("unknown flag %q (usage: %s ui [overview|incidents|vulns|clean|ask|cron])", aArg, appName)
		}
		if tabArg != "" {
			return fmt.Errorf("unexpected extra argument %q (usage: %s ui [overview|incidents|vulns|clean|ask|cron])", aArg, appName)
		}
		tabArg = aArg
	}

	initialTab, err := ParseInitialTab(tabArg)
	if err != nil {
		return err
	}

	if !IsInteractiveTTY() {
		return fmt.Errorf("%s ui requires an interactive terminal (TTY); use CLI commands like '%s status --json' or '%s incidents --json' for non-interactive output", appName, appName, appName)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	hubMgr := NewRemoteHubManagerForApp(appName, "", buildTUIDialOpts())
	defer func() { _ = hubMgr.Close() }()

	remotesCfg, err := remote.LoadRemotes("")
	if err != nil {
		return err
	}

	var backend tui.Backend
	if strings.TrimSpace(hubFlag) != "" || len(remotesCfg.Remotes) > 0 {
		prof, rErr := remotesCfg.Resolve(hubFlag)
		if rErr != nil {
			if strings.TrimSpace(hubFlag) != "" {
				return fmt.Errorf("%w (run '%s connect %s' to pair this host)", rErr, appName, strings.TrimSpace(hubFlag))
			}
		} else {
			dialCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			cli, cErr := remote.NewClient(dialCtx, *prof, buildInteractiveDialOpts(false))
			cancel()
			if cErr != nil {
				return cErr
			}
			hubMgr.SetActiveClient(cli)
			backend = NewRemoteBackend(cli)
		}
	}

	updVer := CachedUpdateHintVersion(ver, "", false)
	if updVer == "" {
		AsyncRefreshUpdateCache(ver, "")
	}
	return tui.Run(ctx, tui.Options{
		Backend:                backend,
		HubManager:             hubMgr,
		InitialTab:             initialTab,
		Version:                ver,
		UpdateAvailableVersion: updVer,
	})
}

type connectFlags struct {
	Target           string
	Name             string
	IdentityFile     string
	ProxyJump        string
	RemoteURL        string
	TLSSkipVerify    bool
	AcceptNewHostKey bool
	ShowHelp         bool
}

func parseConnectArgs(appName string, args []string) (connectFlags, error) {
	var f connectFlags
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case IsHelpFlag(a):
			f.ShowHelp = true
			return f, nil
		case a == "-n" || a == "--name":
			if i+1 >= len(args) {
				return f, fmt.Errorf("flag %s requires a hub name", a)
			}
			f.Name = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--name="):
			f.Name = strings.TrimSpace(strings.TrimPrefix(a, "--name="))
		case strings.HasPrefix(a, "-n="):
			f.Name = strings.TrimSpace(strings.TrimPrefix(a, "-n="))
		case a == "-i" || a == "--identity":
			if i+1 >= len(args) {
				return f, fmt.Errorf("flag %s requires a private key path", a)
			}
			f.IdentityFile = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--identity="):
			f.IdentityFile = strings.TrimSpace(strings.TrimPrefix(a, "--identity="))
		case strings.HasPrefix(a, "-i="):
			f.IdentityFile = strings.TrimSpace(strings.TrimPrefix(a, "-i="))
		case a == "--proxy-jump" || a == "-J":
			if i+1 >= len(args) {
				return f, fmt.Errorf("flag %s requires a jump host", a)
			}
			f.ProxyJump = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--proxy-jump="):
			f.ProxyJump = strings.TrimSpace(strings.TrimPrefix(a, "--proxy-jump="))
		case a == "--remote-url":
			if i+1 >= len(args) {
				return f, fmt.Errorf("flag %s requires a URL", a)
			}
			f.RemoteURL = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--remote-url="):
			f.RemoteURL = strings.TrimSpace(strings.TrimPrefix(a, "--remote-url="))
		case a == "--tls-skip-verify":
			f.TLSSkipVerify = true
		case a == "--accept-new-hostkey":
			f.AcceptNewHostKey = true
		case strings.HasPrefix(a, "-"):
			return f, fmt.Errorf("unknown flag %q (usage: %s connect [alias|user@host[:port]] [flags])", a, appName)
		default:
			if f.Target != "" {
				return f, fmt.Errorf("unexpected extra argument %q", a)
			}
			f.Target = strings.TrimSpace(a)
		}
	}
	return f, nil
}

// RunConnect pairs a remote Linux Hub over SSH public-key authentication.
func (a *App) RunConnect(args []string) error {
	appName := a.Meta.EffectiveAppName()
	flags, err := parseConnectArgs(appName, args)
	if err != nil {
		return err
	}
	if flags.ShowHelp {
		fmt.Fprintf(os.Stdout, "Usage: %s connect [alias|user@host[:port]] [flags]\n", appName)
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Pair a remote Linux Vigil Hub using strict SSH public-key authentication.")
		fmt.Fprintln(os.Stdout, "When no target is provided in an interactive terminal, lists hosts from ~/.ssh/config and known_hosts.")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Flags:")
		fmt.Fprintln(os.Stdout, "  -n, --name <name>         Custom profile name (default: Hub node_name)")
		fmt.Fprintln(os.Stdout, "  -i, --identity <path>     SSH private key path")
		fmt.Fprintln(os.Stdout, "  -J, --proxy-jump <host>   SSH ProxyJump bastion host")
		fmt.Fprintln(os.Stdout, "      --remote-url <url>    Override remote Hub loopback API URL")
		fmt.Fprintln(os.Stdout, "      --tls-skip-verify     Allow self-signed loopback HTTPS on pinned SSH host")
		fmt.Fprintln(os.Stdout, "      --accept-new-hostkey  Accept first-seen unknown SSH host key (still rejects mismatches)")
		return nil
	}

	st := a.styler(os.Stdout)
	target := flags.Target
	if target == "" {
		if !IsStdinTerminal() {
			return fmt.Errorf("target SSH host required (usage: %s connect [alias|user@host[:port]])", appName)
		}
		picked, pErr := runSmartHostPicker(st)
		if pErr != nil {
			return pErr
		}
		target = picked
	}

	dialOpts := buildInteractiveDialOpts(flags.AcceptNewHostKey)
	pairOpts := remote.PairOptions{
		Target:             target,
		Name:               flags.Name,
		IdentityFile:       flags.IdentityFile,
		ProxyJump:          flags.ProxyJump,
		RemoteURL:          flags.RemoteURL,
		TLSSkipVerify:      flags.TLSSkipVerify,
		KnownHostsPath:     dialOpts.KnownHostsPath,
		DisableSSHAgent:    dialOpts.DisableSSHAgent,
		DisableDefaultKeys: dialOpts.DisableDefaultKeys,
		Timeout:            dialOpts.Timeout,
		PassphraseFn:       dialOpts.PassphraseFn,
		TrustHostKeyFn:     dialOpts.TrustHostKeyFn,
		OnStatus: func(msg string) {
			st.Info(os.Stdout, "%s", CleanTerm(msg))
		},
	}
	if IsStdinTerminal() {
		pairOpts.ManualTokenFn = promptManualHubToken
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	prof, ov, err := remote.ProbeAndPair(ctx, pairOpts)
	if err != nil {
		return err
	}

	cfg, err := remote.LoadRemotes("")
	if err != nil {
		return err
	}
	if strings.TrimSpace(flags.Name) != "" {
		if cErr := remote.CheckProfileConflict(cfg, prof.Name, prof.SSHHost, prof.SSHPort, prof.HostKeyFP); cErr != nil {
			return cErr
		}
	} else {
		prof.Name = remote.EnsureUniqueProfileName(cfg, prof.Name, prof.SSHHost, prof.SSHPort, prof.HostKeyFP)
	}
	if err := cfg.AddOrUpdate(*prof); err != nil {
		return err
	}
	_ = cfg.SetActive(prof.Name)
	if err := remote.SaveRemotes("", cfg); err != nil {
		return err
	}

	st.OK(os.Stdout, "Connected and saved Hub %s (%s · ssh-key ✓ · token=%s)", st.Bold(CleanTerm(prof.Name)), CleanTerm(prof.SSHTarget()), CleanTerm(prof.TokenMode))
	if ov != nil {
		tw := NewTable(os.Stdout)
		fmt.Fprintf(tw, "  Hub:\t%s (%s, %s)\n", CleanTerm(ov.NodeName), CleanTerm(string(ov.Role)), CleanTerm(NonEmptyStr(ov.Version, prof.LastHubVersion, "dev")))
		fmt.Fprintf(tw, "  Fleet:\t%d/%d online nodes · %d open alerts (%d crit) · %d vulns (%d KEV)\n",
			ov.OnlineNodes, max(ov.NodeCount, 1), ov.ActiveIncidents, ov.CriticalIncidents, ov.OpenVulns, ov.KEVVulns)
		fmt.Fprintf(tw, "  Resources:\tCPU %.1f%% · Disk %.1f%% · AI $%.3f/$%.2f\n",
			ov.Survival.CPUPct, ov.Survival.DiskPct, ov.DailySpendUSD, ov.DailyBudgetUSD)
		_ = tw.Flush()
	}

	if IsInteractiveTTY() {
		fmt.Fprintln(os.Stdout)
		if PromptYesNo("Open Sentinel TUI now? [Y/n]: ", true) {
			return a.RunTUI(prof.Name, nil)
		}
	}
	return nil
}

func runSmartHostPicker(st Styler) (string, error) {
	hosts := remote.DiscoverSSHHosts()
	st.Header(os.Stdout, "SSH Smart Connect (key-only)")
	reader := bufio.NewReader(os.Stdin)

	if len(hosts) == 0 {
		fmt.Fprintln(os.Stdout, "No hosts found in ~/.ssh/config or ~/.ssh/known_hosts.")
		fmt.Fprint(os.Stdout, "Enter SSH target (alias or user@host[:port]): ")
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return "", err
		}
		target := strings.TrimSpace(line)
		if target == "" {
			return "", errors.New("no SSH target entered")
		}
		return target, nil
	}

	maxShow := len(hosts)
	if maxShow > 20 {
		maxShow = 20
	}
	fmt.Fprintln(os.Stdout)
	tw := NewTable(os.Stdout)
	for i := 0; i < maxShow; i++ {
		h := hosts[i]
		src := "~/.ssh/config"
		if h.Source == remote.HostSourceKnownHosts {
			src = "known_hosts"
		}
		jump := ""
		if h.ProxyJump != "" {
			jump = " via " + CleanTerm(h.ProxyJump)
		}
		fmt.Fprintf(tw, "  [%d]\t%s\t%s\t%s\n", i+1, st.Bold(CleanTerm(h.Alias)), CleanTerm(h.Target())+jump, st.Dim(src))
	}
	fmt.Fprintf(tw, "  [0]\t%s\t%s\n", st.Bold("Custom"), st.Dim("Enter custom user@host[:port]"))
	_ = tw.Flush()
	fmt.Fprintln(os.Stdout)
	fmt.Fprintf(os.Stdout, "Select host [1-%d, 0 for custom]: ", maxShow)

	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	choice := strings.TrimSpace(line)
	if choice == "" {
		return "", errors.New("selection cancelled")
	}
	if n, convErr := strconv.Atoi(choice); convErr == nil {
		if n == 0 {
			fmt.Fprint(os.Stdout, "Enter SSH target (alias or user@host[:port]): ")
			customLine, cErr := reader.ReadString('\n')
			if cErr != nil && len(customLine) == 0 {
				return "", cErr
			}
			target := strings.TrimSpace(customLine)
			if target == "" {
				return "", errors.New("no SSH target entered")
			}
			return target, nil
		}
		if n >= 1 && n <= maxShow {
			picked := hosts[n-1]
			if picked.Source == remote.HostSourceSSHConfig && picked.Alias != "" {
				return picked.Alias, nil
			}
			return picked.Target(), nil
		}
		return "", fmt.Errorf("invalid selection %d (expected 0-%d)", n, maxShow)
	}
	// Allow typing an alias or user@host directly at the picker prompt.
	return choice, nil
}

// RunHubs manages saved SSH Hub profiles (~/.config/vigil/remotes.yaml).
func (a *App) RunHubs(args []string) error {
	appName := a.Meta.EffectiveAppName()
	if len(args) > 0 && IsHelpFlag(args[0]) {
		fmt.Fprintf(os.Stdout, "Usage: %s hubs [ls [--json] | use <name> | rm <name> | add ...]\n", appName)
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Manage saved remote SSH Vigil Hub profiles (~/.config/vigil/remotes.yaml).")
		return nil
	}

	sub := "ls"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		subArgs = args[1:]
	}

	st := a.styler(os.Stdout)
	switch sub {
	case "ls", "list":
		jsonOut := false
		for _, arg := range subArgs {
			switch arg {
			case "--json":
				jsonOut = true
			case "-h", "--help":
				fmt.Fprintf(os.Stdout, "Usage: %s hubs ls [--json]\n", appName)
				return nil
			default:
				return fmt.Errorf("unknown argument %q (usage: %s hubs ls [--json])", arg, appName)
			}
		}
		cfg, err := remote.LoadRemotes("")
		if err != nil {
			return err
		}
		profiles := cfg.List()
		if jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"active":  cfg.Active,
				"remotes": profiles,
			})
		}
		if len(profiles) == 0 {
			st.Info(os.Stdout, "No remote Hubs configured. Run '%s connect' to pair a Linux Hub over SSH key.", appName)
			return nil
		}
		st.Header(os.Stdout, "saved SSH Hubs")
		tw := NewTable(os.Stdout)
		fmt.Fprintf(tw, "  \tNAME\tSSH TARGET\tTOKEN\tVERSION\tREMOTE URL\n")
		for _, p := range profiles {
			mark := " "
			if p.Name == cfg.Active {
				mark = st.Green("*")
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				mark,
				CleanTerm(p.Name),
				CleanTerm(p.SSHTarget()),
				CleanTerm(p.TokenMode),
				CleanTerm(NonEmptyStr(p.LastHubVersion, "-")),
				CleanTerm(p.RemoteURL))
		}
		_ = tw.Flush()
		return nil

	case "use", "switch", "select":
		if len(subArgs) != 1 || IsHelpFlag(subArgs[0]) {
			if len(subArgs) > 0 && IsHelpFlag(subArgs[0]) {
				fmt.Fprintf(os.Stdout, "Usage: %s hubs use <name>\n", appName)
				return nil
			}
			return fmt.Errorf("usage: %s hubs use <name>", appName)
		}
		cfg, err := remote.LoadRemotes("")
		if err != nil {
			return err
		}
		prof, err := cfg.Resolve(subArgs[0])
		if err != nil {
			return err
		}
		if err := cfg.SetActive(prof.Name); err != nil {
			return err
		}
		if err := remote.SaveRemotes("", cfg); err != nil {
			return err
		}
		st.OK(os.Stdout, "Active Hub set to %s (%s)", st.Bold(CleanTerm(prof.Name)), CleanTerm(prof.SSHTarget()))
		return nil

	case "rm", "remove", "delete", "del":
		if len(subArgs) != 1 || IsHelpFlag(subArgs[0]) {
			if len(subArgs) > 0 && IsHelpFlag(subArgs[0]) {
				fmt.Fprintf(os.Stdout, "Usage: %s hubs rm <name>\n", appName)
				return nil
			}
			return fmt.Errorf("usage: %s hubs rm <name>", appName)
		}
		cfg, err := remote.LoadRemotes("")
		if err != nil {
			return err
		}
		prof, err := cfg.Resolve(subArgs[0])
		if err != nil {
			return err
		}
		if err := cfg.Remove(prof.Name); err != nil {
			return err
		}
		if err := remote.SaveRemotes("", cfg); err != nil {
			return err
		}
		st.OK(os.Stdout, "Removed Hub %s", CleanTerm(prof.Name))
		return nil

	case "add", "connect", "pair":
		return a.RunConnect(subArgs)

	default:
		return fmt.Errorf("unknown hubs subcommand %q (expected ls, use, rm, or add)", sub)
	}
}

// RunRemoteStatus fetches and renders the remote Hub overview, fleet nodes, and telemetry.
func (a *App) RunRemoteStatus(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	ver := a.Meta.EffectiveVersion()
	jsonOut := false
	for _, arg := range args {
		switch strings.TrimSpace(arg) {
		case "-h", "--help", "-help":
			fmt.Fprintf(os.Stdout, "Usage: %s status [--json] [-H <hub>]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Show remote Hub overview, survival telemetry, fleet nodes, open alerts, and AI spend.")
			return nil
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown argument %q (usage: %s status [--json])", arg, appName)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	ov, err := cli.Overview(ctx)
	if err != nil {
		return err
	}
	nodes, _ := cli.Nodes(ctx)

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"hub":      prof.Name,
			"target":   prof.SSHTarget(),
			"overview": ov,
			"nodes":    nodes,
		})
	}

	st := a.styler(os.Stdout)
	subtitle := fmt.Sprintf("%s (%s · ssh-key ✓)", CleanTerm(prof.Name), CleanTerm(prof.SSHTarget()))
	st.Header(os.Stdout, subtitle)

	tw := NewTable(os.Stdout)
	pausedTag := ""
	if ov.Paused {
		pausedTag = "  " + st.Yellow("[PAUSED]")
	}
	memUsedPct := 0.0
	if ov.Survival.MemTotalBytes > 0 && ov.Survival.MemAvailBytes <= ov.Survival.MemTotalBytes {
		memUsedPct = float64(ov.Survival.MemTotalBytes-ov.Survival.MemAvailBytes) * 100.0 / float64(ov.Survival.MemTotalBytes)
	}
	fmt.Fprintf(tw, "  Hub:\t%s  role=%s  status=%s  version=%s%s\n",
		st.Bold(CleanTerm(ov.NodeName)),
		CleanTerm(string(ov.Role)),
		CleanTerm(string(ov.Status)),
		CleanTerm(NonEmptyStr(ov.Version, prof.LastHubVersion, "dev")),
		pausedTag)
	fmt.Fprintf(tw, "  Resources:\tCPU %.1f%% · Mem %.1f%% (%s free) · Disk %.1f%% (%s free) · Load %.2f\n",
		ov.Survival.CPUPct, memUsedPct, HumanBytes(ov.Survival.MemAvailBytes), ov.Survival.DiskPct, HumanBytes(ov.Survival.DiskFreeBytes), ov.Survival.Load1)
	fmt.Fprintf(tw, "  Security:\t%d open alerts (%d crit) · %d vulns (%d KEV) · %d public ports\n",
		ov.ActiveIncidents, ov.CriticalIncidents, ov.OpenVulns, ov.KEVVulns, ov.ExposedPorts)
	fmt.Fprintf(tw, "  AI Spend:\t$%.4f / $%.2f today (cache hit %.0f%%)\n",
		ov.DailySpendUSD, ov.DailyBudgetUSD, ov.CacheHitPct)
	_ = tw.Flush()

	if len(nodes) > 0 {
		st.Section(os.Stdout, fmt.Sprintf("Fleet Nodes (%d/%d online)", ov.OnlineNodes, len(nodes)))
		ntw := NewTable(os.Stdout)
		fmt.Fprintf(ntw, "  NODE\tSTATUS\tUPTIME\tADDR\tCLOUD\n")
		for _, n := range nodes {
			fmt.Fprintf(ntw, "  %s\t%s\t%s\t%s\t%s\n",
				CleanTerm(NonEmptyStr(n.Name, n.ID)),
				FormatNodeStatus(st, n.Status),
				FormatUptimeShort(n.UptimeSec),
				CleanTerm(NonEmptyStr(n.RemoteAddr, "-")),
				CleanTerm(NonEmptyStr(n.CloudProvider, "-")))
		}
		_ = ntw.Flush()
	}
	if hintVer := CachedUpdateHintVersion(ver, "", true); hintVer != "" {
		fmt.Fprintf(os.Stdout, "\n%s\n", st.Dim(fmt.Sprintf("↑ %s %s available — run '%s upd' to update", appName, CleanTerm(hintVer), appName)))
	} else if ov.UpdateAvailable && updater.ValidTag(ov.LatestVersion) {
		fmt.Fprintf(os.Stdout, "\n%s\n", st.Dim(fmt.Sprintf("↑ hub release %s available — run 'sudo vigil upd' on the hub", CleanTerm(ov.LatestVersion))))
	}
	return nil
}

// RunRemoteIncidents lists incidents from the connected Vigil Hub.
func (a *App) RunRemoteIncidents(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	var (
		jsonOut bool
		nodeID  string
		status  = core.IncidentStatusOpen
		limit   = 50
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case IsHelpFlag(arg):
			fmt.Fprintf(os.Stdout, "Usage: %s incidents [--all] [--status <status>] [--node <id>] [--limit <n>] [--json]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintf(os.Stdout, "List incidents from the connected Vigil Hub. Aliases: %s inc, %s alerts.\n", appName, appName)
			return nil
		case arg == "--json":
			jsonOut = true
		case arg == "--all" || arg == "-a":
			status = ""
		case arg == "--node" || arg == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", arg)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "--node="))
		case arg == "--status":
			if i+1 >= len(args) {
				return errors.New("flag --status requires a value")
			}
			status = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--status="):
			status = strings.TrimSpace(strings.TrimPrefix(arg, "--status="))
		case arg == "--limit":
			if i+1 >= len(args) {
				return errors.New("flag --limit requires an integer")
			}
			n, err := strconv.Atoi(strings.TrimSpace(args[i+1]))
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid --limit %q", args[i+1])
			}
			limit = n
			i++
		case strings.HasPrefix(arg, "--limit="):
			raw := strings.TrimSpace(strings.TrimPrefix(arg, "--limit="))
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid --limit %q", raw)
			}
			limit = n
		default:
			return fmt.Errorf("unknown argument %q (usage: %s incidents [--all] [--node <id>] [--json])", arg, appName)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	items, err := cli.Incidents(ctx, nodeID, status, limit)
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}

	st := a.styler(os.Stdout)
	st.Header(os.Stdout, fmt.Sprintf("incidents · %s (%d)", CleanTerm(prof.Name), len(items)))
	if len(items) == 0 {
		st.OK(os.Stdout, "No matching incidents.")
		return nil
	}

	tw := NewTable(os.Stdout)
	fmt.Fprintf(tw, "  ID\tSEV\tSTATUS\tNODE\tVERDICT\tTITLE\n")
	for _, inc := range items {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			CleanTerm(inc.ID),
			SeverityBadge(st, CleanTerm(string(inc.Severity))),
			CleanTerm(inc.Status),
			CleanTerm(NonEmptyStr(inc.NodeID, "-")),
			CleanTerm(NonEmptyStr(string(inc.Verdict), "-")),
			Truncate(CleanTerm(inc.Title), 56))
	}
	_ = tw.Flush()
	fmt.Fprintln(os.Stdout, st.Dim(fmt.Sprintf("  Use '%s resolve <id>' or '%s mute <id>' to act on an incident.", appName, appName)))
	return nil
}

// RunRemoteVulns lists OSV.dev + CISA KEV vulnerability findings from the Hub.
func (a *App) RunRemoteVulns(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	var (
		jsonOut bool
		doScan  bool
		nodeID  string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case IsHelpFlag(arg):
			fmt.Fprintf(os.Stdout, "Usage: %s vulns [--node <id>] [--scan] [--json]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintf(os.Stdout, "List OSV.dev + CISA KEV vulnerability findings from the connected Vigil Hub. Alias: %s cve.\n", appName)
			return nil
		case arg == "--json":
			jsonOut = true
		case arg == "--scan":
			doScan = true
		case arg == "--node" || arg == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", arg)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "--node="))
		default:
			return fmt.Errorf("unknown argument %q (usage: %s vulns [--node <id>] [--scan] [--json])", arg, appName)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if doScan {
		if err := cli.ScanVulns(ctx, nodeID); err != nil {
			return err
		}
	}

	vulns, err := cli.Vulns(ctx, nodeID, "")
	if err != nil {
		return err
	}

	sort.SliceStable(vulns, func(i, j int) bool {
		if vulns[i].KEV != vulns[j].KEV {
			return vulns[i].KEV
		}
		if vulns[i].Exposed != vulns[j].Exposed {
			return vulns[i].Exposed
		}
		return vulns[i].CVSS > vulns[j].CVSS
	})

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(vulns)
	}

	st := a.styler(os.Stdout)
	st.Header(os.Stdout, fmt.Sprintf("vulnerabilities · %s (%d)", CleanTerm(prof.Name), len(vulns)))
	if len(vulns) == 0 {
		st.OK(os.Stdout, "No vulnerabilities found.")
		return nil
	}

	tw := NewTable(os.Stdout)
	fmt.Fprintf(tw, "  CVE\tPKG\tNODE\tCVSS\tFLAGS\tSTATUS\tFIX\n")
	for _, v := range vulns {
		var flags []string
		if v.KEV {
			flags = append(flags, st.Red("KEV"))
		}
		if v.Exposed {
			flags = append(flags, st.Yellow("EXPOSED"))
		}
		flagStr := "-"
		if len(flags) > 0 {
			flagStr = strings.Join(flags, ",")
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%.1f\t%s\t%s\t%s\n",
			CleanTerm(v.CVE),
			Truncate(CleanTerm(v.Pkg), 24),
			CleanTerm(NonEmptyStr(v.NodeID, "-")),
			v.CVSS,
			flagStr,
			CleanTerm(NonEmptyStr(v.Status, core.VulnStatusOpen)),
			CleanTerm(NonEmptyStr(v.PatchVersion, "-")))
	}
	_ = tw.Flush()
	return nil
}

// RunRemoteCron lists cron jobs and systemd timers from the connected Vigil Hub.
func (a *App) RunRemoteCron(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	var (
		jsonOut        bool
		suspiciousOnly bool
		nodeID         string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case IsHelpFlag(arg):
			fmt.Fprintf(os.Stdout, "Usage: %s cron [--node <id>] [--suspicious] [--json]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintf(os.Stdout, "List cron jobs and systemd timers from the connected Vigil Hub. Aliases: %s crons, %s timers.\n", appName, appName)
			return nil
		case arg == "--json":
			jsonOut = true
		case arg == "--suspicious" || arg == "-s":
			suspiciousOnly = true
		case arg == "--node" || arg == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", arg)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "--node="))
		case strings.HasPrefix(arg, "-n="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "-n="))
		default:
			return fmt.Errorf("unknown argument %q (usage: %s cron [--node <id>] [--suspicious] [--json])", arg, appName)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	resp, err := cli.ListCronJobs(ctx, nodeID)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return fmt.Errorf("remote Hub does not support /api/cron yet (upgrade Hub to v0.5.0+): %w", err)
		}
		return err
	}

	items := make([]core.CronJob, 0, len(resp.CronJobs))
	suspCount := 0
	for _, j := range resp.CronJobs {
		if suspiciousOnly && !j.Suspicious {
			continue
		}
		items = append(items, j)
		if j.Suspicious {
			suspCount++
		}
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Suspicious != items[j].Suspicious {
			return items[i].Suspicious
		}
		if items[i].NodeID != items[j].NodeID {
			return items[i].NodeID < items[j].NodeID
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		if items[i].Source != items[j].Source {
			return items[i].Source < items[j].Source
		}
		return items[i].Schedule < items[j].Schedule
	})

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(remote.CronListResponse{
			CronJobs:   items,
			Total:      len(items),
			Suspicious: suspCount,
		})
	}

	st := a.styler(os.Stdout)
	subtitle := fmt.Sprintf("cron & timers · %s", CleanTerm(prof.Name))
	if nodeID != "" {
		subtitle += "/" + CleanTerm(nodeID)
	}
	if suspiciousOnly {
		subtitle += " · suspicious"
	}
	st.Header(os.Stdout, subtitle)

	if len(items) == 0 {
		if suspiciousOnly {
			st.OK(os.Stdout, "No suspicious cron jobs or systemd timers found.")
		} else {
			st.OK(os.Stdout, "No cron jobs or systemd timers found.")
		}
		fmt.Fprintf(os.Stdout, "  %d jobs (%d suspicious)\n", len(items), suspCount)
		return nil
	}

	tw := NewTable(os.Stdout)
	fmt.Fprintf(tw, "  NODE\tKIND\tSCHEDULE\tUSER\tRISK\tCOMMAND\n")
	for _, j := range items {
		riskCol := st.Dim("ok")
		if j.Suspicious {
			reason := CleanTerm(strings.TrimSpace(j.RiskReason))
			if reason != "" {
				riskCol = st.Red("RISK: " + Truncate(reason, 28))
			} else {
				riskCol = st.Red("RISK")
			}
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			CleanTerm(NonEmptyStr(j.NodeID, "-")),
			CleanTerm(NonEmptyStr(j.Kind, "cron")),
			CleanTerm(NonEmptyStr(j.Schedule, "-")),
			CleanTerm(NonEmptyStr(j.User, "-")),
			riskCol,
			Truncate(CleanTerm(NonEmptyStr(j.Command, "-")), 64))
	}
	_ = tw.Flush()
	fmt.Fprintf(os.Stdout, "  %d jobs (%d suspicious)\n", len(items), suspCount)
	return nil
}

// RunRemoteClean runs Smart Disk & Cache Hygiene analysis and optional cleanup.
func (a *App) RunRemoteClean(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	var (
		nodeID  string
		autoYes bool
		jsonOut bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case IsHelpFlag(arg):
			fmt.Fprintf(os.Stdout, "Usage: %s clean [node] [--node <id>] [--yes|-y] [--json]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Run Smart Disk & Cache Hygiene analysis on a remote Hub/node and optionally execute safe cleanup.")
			return nil
		case arg == "--yes" || arg == "-y":
			autoYes = true
		case arg == "--json":
			jsonOut = true
		case arg == "--node" || arg == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", arg)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "--node="))
		case strings.HasPrefix(arg, "-"):
			return fmt.Errorf("unknown flag %q (usage: %s clean [node] [--yes] [--json])", arg, appName)
		default:
			if nodeID != "" {
				return fmt.Errorf("unexpected extra argument %q", arg)
			}
			nodeID = strings.TrimSpace(arg)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	st := a.styler(os.Stdout)
	if !jsonOut {
		targetLabel := prof.Name
		if nodeID != "" {
			targetLabel = prof.Name + "/" + nodeID
		}
		st.Info(os.Stdout, "Analyzing disk & safe cache candidates on %s...", CleanTerm(targetLabel))
	}

	inc, err := cli.TriggerClean(ctx, nodeID)
	if err != nil {
		return err
	}
	rep := buildCleanReportWithEnrichment(ctx, cli, inc, nodeID)

	if jsonOut && !autoYes {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	if !jsonOut {
		st.Header(os.Stdout, fmt.Sprintf("disk hygiene · %s (%s)", CleanTerm(NonEmptyStr(rep.NodeID, prof.Name)), CleanTerm(rep.Mount)))
		if rep.DiskUsedPct > 0 || rep.DiskFreeMB > 0 {
			fmt.Fprintf(os.Stdout, "  Root Disk (%s): %.1f%% used · %.0f MiB free\n", CleanTerm(rep.Mount), rep.DiskUsedPct, rep.DiskFreeMB)
		}
		if rep.Summary != "" {
			fmt.Fprintf(os.Stdout, "  %s\n", CleanTermMultiline(rep.Summary))
		}
		if len(rep.Candidates) > 0 {
			st.Section(os.Stdout, fmt.Sprintf("Reclaimable Candidates (%.1f MiB total)", rep.TotalReclaimMB))
			tw := NewTable(os.Stdout)
			fmt.Fprintf(tw, "  CATEGORY\tTARGET\tSIZE\tSAFETY\n")
			for _, c := range rep.Candidates {
				badge := st.Green("SAFE")
				if !c.Safe {
					badge = st.Yellow("REVIEW")
				}
				sizeStr := "-"
				if c.ReclaimableMB > 0 {
					sizeStr = fmt.Sprintf("%.1f MiB", c.ReclaimableMB)
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", CleanTerm(c.Category), CleanTerm(c.Target), sizeStr, badge)
			}
			_ = tw.Flush()
		}
		if len(rep.ProtectedDirs) > 0 {
			st.Section(os.Stdout, "Protected Data Directories (untouched)")
			for _, d := range rep.ProtectedDirs {
				fmt.Fprintf(os.Stdout, "  %s %s\n", st.Dim("•"), CleanTerm(d))
			}
		}
		if len(rep.Candidates) == 0 && rep.ProposedPlan != "" {
			st.Section(os.Stdout, "Proposed Plan")
			fmt.Fprintln(os.Stdout, CleanTermMultiline(rep.ProposedPlan))
		}
	}

	if rep.CanResolve && rep.IncidentID != "" {
		execute := false
		if autoYes {
			execute = true
		} else if !jsonOut && IsInteractiveTTY() {
			fmt.Fprintln(os.Stdout)
			execute = PromptYesNo(fmt.Sprintf("Execute safe cleanup now (%.1f MiB)? [y/N]: ", rep.TotalReclaimMB), false)
		} else if !jsonOut {
			st.Info(os.Stdout, "Pass --yes or run '%s resolve %s' to execute safe cleanup.", appName, CleanTerm(rep.IncidentID))
		}

		if execute {
			resp, rErr := cli.ResolveIncident(ctx, rep.IncidentID)
			if rErr != nil {
				return rErr
			}
			if jsonOut {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"report":  rep,
					"execute": resp,
				})
			}
			st.OK(os.Stdout, "%s", CleanTerm(NonEmptyStr(resp.Message, fmt.Sprintf("Cleanup executed (incident %s: %s)", resp.ID, resp.Status))))
			return nil
		} else if !jsonOut && IsInteractiveTTY() {
			st.Info(os.Stdout, "Skipped execution (run '%s resolve %s' anytime).", appName, CleanTerm(rep.IncidentID))
		}
	}

	// Always emit valid JSON when --json is requested (even with --yes when disk is clean / !rep.CanResolve).
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"report":   rep,
			"executed": false,
		})
	}
	return nil
}

// RunRemoteAsk asks the connected Hub's AI sentinel a read-only question.
func (a *App) RunRemoteAsk(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	var (
		nodeID string
		parts  []string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--" && len(parts) == 0:
			parts = append(parts, args[i+1:]...)
			i = len(args)
		case IsHelpFlag(arg) && len(parts) == 0:
			fmt.Fprintf(os.Stdout, "Usage: %s ask [--node <id>] [node] <question...>\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Ask the Vigil AI sentinel a read-only operational or security question.")
			return nil
		case (arg == "--node" || arg == "-n") && len(parts) == 0:
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", arg)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--node=") && len(parts) == 0:
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "--node="))
		default:
			parts = append(parts, arg)
		}
	}

	if len(parts) == 0 {
		return fmt.Errorf("usage: %s ask [--node <id>] [node] <question...>", appName)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	// If no explicit --node flag and multiple tokens were provided, check if the first token
	// names a known node in the fleet so `vigil ask prod-eu-1 why is disk full?` works naturally.
	if nodeID == "" && len(parts) >= 2 && !strings.ContainsAny(parts[0], " \t?!") {
		if nodes, nErr := cli.Nodes(ctx); nErr == nil {
			cand := parts[0]
			for _, n := range nodes {
				if strings.EqualFold(n.ID, cand) || strings.EqualFold(n.Name, cand) {
					nodeID = n.ID
					parts = parts[1:]
					break
				}
			}
		}
	}

	prompt := strings.TrimSpace(strings.Join(parts, " "))
	if prompt == "" {
		return errors.New("question prompt cannot be empty")
	}

	ans, err := cli.Ask(ctx, nodeID, prompt)
	if err != nil {
		return err
	}

	st := a.styler(os.Stdout)
	target := prof.Name
	if nodeID != "" {
		target = prof.Name + "/" + nodeID
	}
	st.Header(os.Stdout, "ask · "+CleanTerm(target))
	fmt.Fprintln(os.Stdout, CleanTermMultiline(strings.TrimSpace(ans)))
	return nil
}

// RunRemoteResolve approves and executes remediation for an open incident.
func (a *App) RunRemoteResolve(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	if len(args) == 0 || IsHelpFlag(args[0]) {
		fmt.Fprintf(os.Stdout, "Usage: %s resolve <incident-id>\n", appName)
		fmt.Fprintln(os.Stdout)
		fmt.Fprintf(os.Stdout, "Approve and execute remediation for an open incident on the connected Hub. Alias: %s approve.\n", appName)
		if len(args) == 0 {
			return errors.New("incident ID is required")
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected extra argument %q (usage: %s resolve <incident-id>)", args[1], appName)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, _, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	resp, err := cli.ResolveIncident(ctx, args[0])
	if err != nil {
		return err
	}
	st := a.styler(os.Stdout)
	st.OK(os.Stdout, "%s", CleanTerm(NonEmptyStr(resp.Message, fmt.Sprintf("Resolved incident %s (%s)", resp.ID, resp.Status))))
	return nil
}

// RunRemoteMute mutes an incident on the connected Vigil Hub.
func (a *App) RunRemoteMute(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	if len(args) == 0 || IsHelpFlag(args[0]) {
		fmt.Fprintf(os.Stdout, "Usage: %s mute <incident-id>\n", appName)
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Mute an incident on the connected Vigil Hub.")
		if len(args) == 0 {
			return errors.New("incident ID is required")
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected extra argument %q (usage: %s mute <incident-id>)", args[1], appName)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, _, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.MuteIncident(ctx, args[0]); err != nil {
		return err
	}
	st := a.styler(os.Stdout)
	st.OK(os.Stdout, "Muted incident %s", CleanTerm(args[0]))
	return nil
}

// RunRemoteScan triggers an immediate deterministic security & survival scan on the Hub.
func (a *App) RunRemoteScan(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	nodeID, helped, err := parseOptionalNodeArg(appName, "scan", "Trigger immediate deterministic security & survival scan on the connected Hub.", args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.TriggerScan(ctx, nodeID); err != nil {
		return err
	}
	st := a.styler(os.Stdout)
	target := prof.Name
	if nodeID != "" {
		target = prof.Name + "/" + nodeID
	}
	st.OK(os.Stdout, "Scan completed on %s", CleanTerm(target))
	return nil
}

// RunRemoteHunt triggers an AI threat hunt on the connected Hub.
func (a *App) RunRemoteHunt(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	nodeID, helped, err := parseOptionalNodeArg(appName, "hunt", "Trigger AI threat hunt on the connected Hub.", args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	inc, err := cli.TriggerHunt(ctx, nodeID)
	if err != nil {
		return err
	}
	st := a.styler(os.Stdout)
	if inc == nil {
		st.OK(os.Stdout, "Threat hunt completed on %s — no new threats detected.", CleanTerm(prof.Name))
		return nil
	}
	st.Header(os.Stdout, fmt.Sprintf("threat hunt · %s (%s)", CleanTerm(prof.Name), CleanTerm(inc.ID)))
	fmt.Fprintf(os.Stdout, "  %s  %s (%s)\n", SeverityBadge(st, CleanTerm(string(inc.Severity))), st.Bold(CleanTerm(inc.Title)), CleanTerm(string(inc.Verdict)))
	if inc.Summary != "" {
		fmt.Fprintf(os.Stdout, "  %s\n", CleanTermMultiline(inc.Summary))
	}
	return nil
}

// RunRemoteUndo reverts a journaled remediation action on the connected Hub.
func (a *App) RunRemoteUndo(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	if len(args) == 0 || IsHelpFlag(args[0]) {
		fmt.Fprintf(os.Stdout, "Usage: %s undo <action-id>\n", appName)
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Revert a journaled remediation action on the connected Vigil Hub.")
		if len(args) == 0 {
			return errors.New("action ID is required")
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected extra argument %q (usage: %s undo <action-id>)", args[1], appName)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.UndoAudit(ctx, args[0]); err != nil {
		return err
	}
	st := a.styler(os.Stdout)
	st.OK(os.Stdout, "Reverted action %s on %s", CleanTerm(args[0]), CleanTerm(prof.Name))
	return nil
}

// RunRemoteNodes lists fleet nodes enrolled on the connected Hub.
func (a *App) RunRemoteNodes(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	jsonOut := false
	for _, arg := range args {
		switch strings.TrimSpace(arg) {
		case "-h", "--help", "-help":
			fmt.Fprintf(os.Stdout, "Usage: %s nodes [ls] [--json]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "List fleet nodes enrolled on the connected Vigil Hub.")
			fmt.Fprintln(os.Stdout, "On a Linux Hub host, local subcommands also include: re-pin, unquarantine, set-cloud.")
			return nil
		case "ls", "list":
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown argument %q (usage: %s nodes [ls] [--json])", arg, appName)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	nodes, err := cli.Nodes(ctx)
	if err != nil {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(nodes)
	}

	st := a.styler(os.Stdout)
	st.Header(os.Stdout, fmt.Sprintf("fleet nodes · %s (%d)", CleanTerm(prof.Name), len(nodes)))
	if len(nodes) == 0 {
		st.Info(os.Stdout, "No remote nodes enrolled (Hub may be running in solo mode).")
		return nil
	}
	tw := NewTable(os.Stdout)
	fmt.Fprintf(tw, "  ID\tNAME\tSTATUS\tUPTIME\tADDR\tCLOUD\n")
	for _, n := range nodes {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			CleanTerm(n.ID),
			CleanTerm(NonEmptyStr(n.Name, n.ID)),
			FormatNodeStatus(st, n.Status),
			FormatUptimeShort(n.UptimeSec),
			CleanTerm(NonEmptyStr(n.RemoteAddr, "-")),
			CleanTerm(NonEmptyStr(n.CloudProvider, "-")))
	}
	_ = tw.Flush()
	return nil
}

// RunRemoteWork opens a quiet deploy/maintenance window on the connected Hub.
func (a *App) RunRemoteWork(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	minutes := 30
	if len(args) > 0 {
		if IsHelpFlag(args[0]) {
			fmt.Fprintf(os.Stdout, "Usage: %s work [duration]\n", appName)
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Open a quiet deploy/maintenance window on the connected Vigil Hub (default 30m).")
			return nil
		}
		if len(args) > 1 {
			return fmt.Errorf("unexpected extra argument %q (usage: %s work [duration])", args[1], appName)
		}
		raw := strings.TrimSpace(args[0])
		if n, err := strconv.Atoi(raw); err == nil {
			if n <= 0 {
				return fmt.Errorf("duration must be positive: %q", raw)
			}
			minutes = n
		} else {
			d, pErr := time.ParseDuration(raw)
			if pErr != nil || d <= 0 {
				return fmt.Errorf("invalid duration %q (expected e.g. 30m, 1h, or 45)", raw)
			}
			minutes = int(math.Ceil(d.Minutes()))
			if minutes < 1 {
				minutes = 1
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.SetWorkWindow(ctx, minutes); err != nil {
		return err
	}
	st := a.styler(os.Stdout)
	st.OK(os.Stdout, "Maintenance window active for %dm on %s", minutes, CleanTerm(prof.Name))
	return nil
}

// RunRemoteAutonomy inspects or toggles Autonomous Sentinel Mode on the Hub.
func (a *App) RunRemoteAutonomy(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	action, helped, err := ParseAutonomyArgs(appName, args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	st := a.styler(os.Stdout)
	if action == "status" {
		enabled, err := cli.GetAutonomousMode(ctx)
		if err != nil {
			return err
		}
		if enabled {
			st.OK(os.Stdout, "Autonomous Sentinel Mode: ON on %s", CleanTerm(prof.Name))
		} else {
			st.Info(os.Stdout, "Autonomous Sentinel Mode: OFF (Supervised) on %s", CleanTerm(prof.Name))
		}
		return nil
	}

	want := action == "on"
	enabled, err := cli.SetAutonomousMode(ctx, want)
	if err != nil {
		return err
	}
	if enabled {
		st.OK(os.Stdout, "Autonomous Sentinel Mode ENABLED on %s", CleanTerm(prof.Name))
	} else {
		st.Info(os.Stdout, "Autonomous Sentinel Mode DISABLED (Supervised) on %s", CleanTerm(prof.Name))
	}
	return nil
}

// RunRemoteAIMode inspects or changes the AI coverage & depth mode on the Hub.
func (a *App) RunRemoteAIMode(hubFlag string, args []string) error {
	appName := a.Meta.EffectiveAppName()
	mode, helped, err := ParseAIModeArgs(appName, args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := a.OpenRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	st := a.styler(os.Stdout)
	if mode == "status" {
		cur, err := cli.GetAIMode(ctx)
		if err != nil {
			return err
		}
		if cur == "" {
			cur = core.AIModeBalanced
		}
		st.Info(os.Stdout, "AI coverage mode on %s: %s", CleanTerm(prof.Name), cur)
		return nil
	}

	applied, err := cli.SetAIMode(ctx, mode)
	if err != nil {
		return err
	}
	st.OK(os.Stdout, "AI coverage mode set to %s on %s", applied, CleanTerm(prof.Name))
	return nil
}

func parseOptionalNodeArg(appName, cmd, summary string, args []string) (nodeID string, helped bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case IsHelpFlag(arg):
			fmt.Fprintf(os.Stdout, "Usage: %s %s [--node <id>]\n\n%s\n", appName, cmd, summary)
			return "", true, nil
		case arg == "--node" || arg == "-n":
			if i+1 >= len(args) {
				return "", false, fmt.Errorf("flag %s requires a node ID", arg)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(arg, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(arg, "--node="))
		case strings.HasPrefix(arg, "-"):
			return "", false, fmt.Errorf("unknown argument %q (usage: %s %s [--node <id>])", arg, appName, cmd)
		default:
			if nodeID != "" {
				return "", false, fmt.Errorf("unexpected extra argument %q", arg)
			}
			nodeID = strings.TrimSpace(arg)
		}
	}
	return nodeID, false, nil
}
