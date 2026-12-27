package main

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
	defaultRemoteDialOpts = func() remote.DialOptions { return remote.DialOptions{} }
	isInteractiveTTYFn    = func() bool {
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

func isInteractiveTTY() bool {
	if isInteractiveTTYFn != nil {
		return isInteractiveTTYFn()
	}
	return false
}

func hasAnyRemoteHub() bool {
	cfg, err := remote.LoadRemotes("")
	if err != nil || cfg == nil {
		return false
	}
	return len(cfg.Remotes) > 0
}

func hasActiveRemoteHub() bool {
	cfg, err := remote.LoadRemotes("")
	if err != nil || cfg == nil || len(cfg.Remotes) == 0 {
		return false
	}
	_, err = cfg.Resolve("")
	return err == nil
}

// shouldUseRemote determines whether a dual-mode subcommand should route over SSH
// to a remote Hub rather than running against the local Linux host.
func shouldUseRemote(hubFlag, cfgFlag, cfgPath string) bool {
	if strings.TrimSpace(hubFlag) != "" {
		return true
	}
	if strings.TrimSpace(cfgFlag) != "" {
		return false
	}
	if runtime.GOOS != "linux" {
		return true
	}
	return !hasLocalConfig(cfgPath) && hasActiveRemoteHub()
}

func cleanTerm(s string) string {
	return tui.SanitizeTerminalText(s, false)
}

func cleanTermMultiline(s string) string {
	return tui.SanitizeTerminalText(s, true)
}

func buildInteractiveDialOpts(acceptNewHostKey bool) remote.DialOptions {
	opts := defaultRemoteDialOpts()
	if opts.PassphraseFn == nil && isStdinTerminal() {
		opts.PassphraseFn = promptSSHPassphrase
	}
	if opts.TrustHostKeyFn == nil {
		if acceptNewHostKey {
			opts.TrustHostKeyFn = func(host, keyType, fp string) (bool, error) {
				st := newStyler(os.Stderr)
				st.info(os.Stderr, "accepting new SSH host key for %s (%s %s)", cleanTerm(host), cleanTerm(keyType), cleanTerm(fp))
				return true, nil
			}
		} else if isStdinTerminal() {
			opts.TrustHostKeyFn = promptTrustHostKey
		}
	}
	return opts
}

func buildTUIDialOpts() remote.DialOptions {
	// Inside Bubble Tea's alt-screen UI, interactive stdin callbacks cannot run directly.
	return defaultRemoteDialOpts()
}

func isStdinTerminal() bool {
	fd, ok := fdToInt(os.Stdin.Fd())
	if !ok {
		return false
	}
	return term.IsTerminal(fd)
}

func promptSSHPassphrase(keyPath string) (string, error) {
	fmt.Fprintf(os.Stderr, "SSH key passphrase for %s: ", cleanTerm(keyPath))
	return readSecretLine()
}

func promptManualHubToken(remoteURL string) (string, error) {
	st := newStyler(os.Stderr)
	st.warn(os.Stderr, "could not fetch token via 'sudo -n vigil token' (run 'sudo vigil token' on the Hub)")
	fmt.Fprintf(os.Stderr, "Hub access token (%s): ", cleanTerm(remoteURL))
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
	st := newStyler(os.Stderr)
	st.warn(os.Stderr, "unknown SSH host key for %s", cleanTerm(host))
	fmt.Fprintf(os.Stderr, "  Key type:    %s\n", cleanTerm(keyType))
	fmt.Fprintf(os.Stderr, "  Fingerprint: %s\n", cleanTerm(fp))
	fmt.Fprintf(os.Stderr, "  Trust and append to ~/.ssh/known_hosts? [y/N]: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func promptYesNo(prompt string, defaultYes bool) bool {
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

func openRemoteClient(ctx context.Context, hubFlag string) (*remote.Client, *remote.RemoteProfile, error) {
	cfg, err := remote.LoadRemotes("")
	if err != nil {
		return nil, nil, err
	}
	prof, err := cfg.Resolve(hubFlag)
	if err != nil {
		if errors.Is(err, remote.ErrNoActiveProfile) {
			return nil, nil, errors.New("no remote Hub configured; run 'vigil connect' to pair a Linux Hub over SSH key")
		}
		return nil, nil, err
	}
	cli, err := remote.NewClient(ctx, *prof, buildInteractiveDialOpts(false))
	if err != nil {
		return nil, nil, err
	}
	return cli, prof, nil
}

// --- vigil ui / tui / dash / top ---

func parseInitialTab(raw string) (tui.Tab, error) {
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

func runTUI(hubFlag string, args []string) error {
	var tabArg string
	for _, a := range args {
		if isHelpFlag(a) {
			fmt.Fprintln(os.Stdout, "Usage: vigil ui [overview|incidents|vulns|clean|ask|cron]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Launch the interactive Sentinel TUI over SSH key-only transport.")
			fmt.Fprintln(os.Stdout, "Aliases: vigil tui, vigil dash, vigil top")
			return nil
		}
		if strings.HasPrefix(a, "-") {
			return fmt.Errorf("unknown flag %q (usage: vigil ui [overview|incidents|vulns|clean|ask|cron])", a)
		}
		if tabArg != "" {
			return fmt.Errorf("unexpected extra argument %q (usage: vigil ui [overview|incidents|vulns|clean|ask|cron])", a)
		}
		tabArg = a
	}

	initialTab, err := parseInitialTab(tabArg)
	if err != nil {
		return err
	}

	if !isInteractiveTTY() {
		return errors.New("vigil ui requires an interactive terminal (TTY); use CLI commands like 'vigil status --json' or 'vigil incidents --json' for non-interactive output")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	hubMgr := newRemoteHubManager("", buildTUIDialOpts())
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
				return fmt.Errorf("%w (run 'vigil connect %s' to pair this host)", rErr, strings.TrimSpace(hubFlag))
			}
		} else {
			dialCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			cli, cErr := remote.NewClient(dialCtx, *prof, buildInteractiveDialOpts(false))
			cancel()
			if cErr != nil {
				return cErr
			}
			hubMgr.SetActiveClient(cli)
			backend = newRemoteBackend(cli)
		}
	}

	updVer := cachedUpdateHintVersion(Version, "", false)
	if updVer == "" {
		asyncRefreshUpdateCache(Version, "")
	}
	return tui.Run(ctx, tui.Options{
		Backend:                backend,
		HubManager:             hubMgr,
		InitialTab:             initialTab,
		Version:                Version,
		UpdateAvailableVersion: updVer,
	})
}

// --- vigil connect / add / pair ---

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

func parseConnectArgs(args []string) (connectFlags, error) {
	var f connectFlags
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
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
			return f, fmt.Errorf("unknown flag %q (usage: vigil connect [alias|user@host[:port]] [flags])", a)
		default:
			if f.Target != "" {
				return f, fmt.Errorf("unexpected extra argument %q", a)
			}
			f.Target = strings.TrimSpace(a)
		}
	}
	return f, nil
}

func runConnect(args []string) error {
	flags, err := parseConnectArgs(args)
	if err != nil {
		return err
	}
	if flags.ShowHelp {
		fmt.Fprintln(os.Stdout, "Usage: vigil connect [alias|user@host[:port]] [flags]")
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

	st := newStyler(os.Stdout)
	target := flags.Target
	if target == "" {
		if !isStdinTerminal() {
			return errors.New("target SSH host required (usage: vigil connect [alias|user@host[:port]])")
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
			st.info(os.Stdout, "%s", cleanTerm(msg))
		},
	}
	if isStdinTerminal() {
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

	st.ok(os.Stdout, "Connected and saved Hub %s (%s · ssh-key ✓ · token=%s)", st.bold(cleanTerm(prof.Name)), cleanTerm(prof.SSHTarget()), cleanTerm(prof.TokenMode))
	if ov != nil {
		tw := newTable(os.Stdout)
		fmt.Fprintf(tw, "  Hub:\t%s (%s, %s)\n", cleanTerm(ov.NodeName), cleanTerm(string(ov.Role)), cleanTerm(nonEmptyStr(ov.Version, prof.LastHubVersion, "dev")))
		fmt.Fprintf(tw, "  Fleet:\t%d/%d online nodes · %d open alerts (%d crit) · %d vulns (%d KEV)\n",
			ov.OnlineNodes, max(ov.NodeCount, 1), ov.ActiveIncidents, ov.CriticalIncidents, ov.OpenVulns, ov.KEVVulns)
		fmt.Fprintf(tw, "  Resources:\tCPU %.1f%% · Disk %.1f%% · AI $%.3f/$%.2f\n",
			ov.Survival.CPUPct, ov.Survival.DiskPct, ov.DailySpendUSD, ov.DailyBudgetUSD)
		_ = tw.Flush()
	}

	if isInteractiveTTY() {
		fmt.Fprintln(os.Stdout)
		if promptYesNo("Open Sentinel TUI now? [Y/n]: ", true) {
			return runTUI(prof.Name, nil)
		}
	}
	return nil
}

func runSmartHostPicker(st styler) (string, error) {
	hosts := remote.DiscoverSSHHosts()
	st.header(os.Stdout, "SSH Smart Connect (key-only)")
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
	tw := newTable(os.Stdout)
	for i := 0; i < maxShow; i++ {
		h := hosts[i]
		src := "~/.ssh/config"
		if h.Source == remote.HostSourceKnownHosts {
			src = "known_hosts"
		}
		jump := ""
		if h.ProxyJump != "" {
			jump = " via " + cleanTerm(h.ProxyJump)
		}
		fmt.Fprintf(tw, "  [%d]\t%s\t%s\t%s\n", i+1, st.bold(cleanTerm(h.Alias)), cleanTerm(h.Target())+jump, st.dim(src))
	}
	fmt.Fprintf(tw, "  [0]\t%s\t%s\n", st.bold("Custom"), st.dim("Enter custom user@host[:port]"))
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

// --- vigil hubs / remote ---

func runHubs(args []string) error {
	if len(args) > 0 && isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil hubs [ls [--json] | use <name> | rm <name> | add ...]")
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

	st := newStyler(os.Stdout)
	switch sub {
	case "ls", "list":
		jsonOut := false
		for _, a := range subArgs {
			switch a {
			case "--json":
				jsonOut = true
			case "-h", "--help":
				fmt.Fprintln(os.Stdout, "Usage: vigil hubs ls [--json]")
				return nil
			default:
				return fmt.Errorf("unknown argument %q (usage: vigil hubs ls [--json])", a)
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
			st.info(os.Stdout, "No remote Hubs configured. Run 'vigil connect' to pair a Linux Hub over SSH key.")
			return nil
		}
		st.header(os.Stdout, "saved SSH Hubs")
		tw := newTable(os.Stdout)
		fmt.Fprintf(tw, "  \tNAME\tSSH TARGET\tTOKEN\tVERSION\tREMOTE URL\n")
		for _, p := range profiles {
			mark := " "
			if p.Name == cfg.Active {
				mark = st.green("*")
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				mark,
				cleanTerm(p.Name),
				cleanTerm(p.SSHTarget()),
				cleanTerm(p.TokenMode),
				cleanTerm(nonEmptyStr(p.LastHubVersion, "-")),
				cleanTerm(p.RemoteURL))
		}
		_ = tw.Flush()
		return nil

	case "use", "switch", "select":
		if len(subArgs) != 1 || isHelpFlag(subArgs[0]) {
			if len(subArgs) > 0 && isHelpFlag(subArgs[0]) {
				fmt.Fprintln(os.Stdout, "Usage: vigil hubs use <name>")
				return nil
			}
			return errors.New("usage: vigil hubs use <name>")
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
		st.ok(os.Stdout, "Active Hub set to %s (%s)", st.bold(cleanTerm(prof.Name)), cleanTerm(prof.SSHTarget()))
		return nil

	case "rm", "remove", "delete", "del":
		if len(subArgs) != 1 || isHelpFlag(subArgs[0]) {
			if len(subArgs) > 0 && isHelpFlag(subArgs[0]) {
				fmt.Fprintln(os.Stdout, "Usage: vigil hubs rm <name>")
				return nil
			}
			return errors.New("usage: vigil hubs rm <name>")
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
		st.ok(os.Stdout, "Removed Hub %s", cleanTerm(prof.Name))
		return nil

	case "add", "connect", "pair":
		return runConnect(subArgs)

	default:
		return fmt.Errorf("unknown hubs subcommand %q (expected ls, use, rm, or add)", sub)
	}
}

// --- Remote Dual-Mode & Client-First Subcommands ---

func runRemoteStatus(hubFlag string, args []string) error {
	jsonOut := false
	for _, a := range args {
		switch strings.TrimSpace(a) {
		case "-h", "--help", "-help":
			fmt.Fprintln(os.Stdout, "Usage: vigil status [--json] [-H <hub>]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Show remote Hub overview, survival telemetry, fleet nodes, open alerts, and AI spend.")
			return nil
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil status [--json])", a)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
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

	st := newStyler(os.Stdout)
	subtitle := fmt.Sprintf("%s (%s · ssh-key ✓)", cleanTerm(prof.Name), cleanTerm(prof.SSHTarget()))
	st.header(os.Stdout, subtitle)

	tw := newTable(os.Stdout)
	pausedTag := ""
	if ov.Paused {
		pausedTag = "  " + st.yellow("[PAUSED]")
	}
	memUsedPct := 0.0
	if ov.Survival.MemTotalBytes > 0 && ov.Survival.MemAvailBytes <= ov.Survival.MemTotalBytes {
		memUsedPct = float64(ov.Survival.MemTotalBytes-ov.Survival.MemAvailBytes) * 100.0 / float64(ov.Survival.MemTotalBytes)
	}
	fmt.Fprintf(tw, "  Hub:\t%s  role=%s  status=%s  version=%s%s\n",
		st.bold(cleanTerm(ov.NodeName)),
		cleanTerm(string(ov.Role)),
		cleanTerm(string(ov.Status)),
		cleanTerm(nonEmptyStr(ov.Version, prof.LastHubVersion, "dev")),
		pausedTag)
	fmt.Fprintf(tw, "  Resources:\tCPU %.1f%% · Mem %.1f%% (%s free) · Disk %.1f%% (%s free) · Load %.2f\n",
		ov.Survival.CPUPct, memUsedPct, humanBytes(ov.Survival.MemAvailBytes), ov.Survival.DiskPct, humanBytes(ov.Survival.DiskFreeBytes), ov.Survival.Load1)
	fmt.Fprintf(tw, "  Security:\t%d open alerts (%d crit) · %d vulns (%d KEV) · %d public ports\n",
		ov.ActiveIncidents, ov.CriticalIncidents, ov.OpenVulns, ov.KEVVulns, ov.ExposedPorts)
	fmt.Fprintf(tw, "  AI Spend:\t$%.4f / $%.2f today (cache hit %.0f%%)\n",
		ov.DailySpendUSD, ov.DailyBudgetUSD, ov.CacheHitPct)
	_ = tw.Flush()

	if len(nodes) > 0 {
		st.section(os.Stdout, fmt.Sprintf("Fleet Nodes (%d/%d online)", ov.OnlineNodes, len(nodes)))
		ntw := newTable(os.Stdout)
		fmt.Fprintf(ntw, "  NODE\tSTATUS\tUPTIME\tADDR\tCLOUD\n")
		for _, n := range nodes {
			fmt.Fprintf(ntw, "  %s\t%s\t%s\t%s\t%s\n",
				cleanTerm(nonEmptyStr(n.Name, n.ID)),
				formatNodeStatus(st, n.Status),
				formatUptimeShort(n.UptimeSec),
				cleanTerm(nonEmptyStr(n.RemoteAddr, "-")),
				cleanTerm(nonEmptyStr(n.CloudProvider, "-")))
		}
		_ = ntw.Flush()
	}
	if hintVer := cachedUpdateHintVersion(Version, "", true); hintVer != "" {
		fmt.Fprintf(os.Stdout, "\n%s\n", st.dim(fmt.Sprintf("↑ vigil %s available — run 'vigil upd' to update", cleanTerm(hintVer))))
	} else if ov.UpdateAvailable && updater.ValidTag(ov.LatestVersion) {
		fmt.Fprintf(os.Stdout, "\n%s\n", st.dim(fmt.Sprintf("↑ hub release %s available — run 'sudo vigil upd' on the hub", cleanTerm(ov.LatestVersion))))
	}
	return nil
}

func runRemoteIncidents(hubFlag string, args []string) error {
	var (
		jsonOut bool
		nodeID  string
		status  = core.IncidentStatusOpen
		limit   = 50
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil incidents [--all] [--status <status>] [--node <id>] [--limit <n>] [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "List incidents from the connected Vigil Hub. Aliases: vigil inc, vigil alerts.")
			return nil
		case a == "--json":
			jsonOut = true
		case a == "--all" || a == "-a":
			status = ""
		case a == "--node" || a == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", a)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "--node="))
		case a == "--status":
			if i+1 >= len(args) {
				return errors.New("flag --status requires a value")
			}
			status = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--status="):
			status = strings.TrimSpace(strings.TrimPrefix(a, "--status="))
		case a == "--limit":
			if i+1 >= len(args) {
				return errors.New("flag --limit requires an integer")
			}
			n, err := strconv.Atoi(strings.TrimSpace(args[i+1]))
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid --limit %q", args[i+1])
			}
			limit = n
			i++
		case strings.HasPrefix(a, "--limit="):
			raw := strings.TrimSpace(strings.TrimPrefix(a, "--limit="))
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 {
				return fmt.Errorf("invalid --limit %q", raw)
			}
			limit = n
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil incidents [--all] [--node <id>] [--json])", a)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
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

	st := newStyler(os.Stdout)
	st.header(os.Stdout, fmt.Sprintf("incidents · %s (%d)", cleanTerm(prof.Name), len(items)))
	if len(items) == 0 {
		st.ok(os.Stdout, "No matching incidents.")
		return nil
	}

	tw := newTable(os.Stdout)
	fmt.Fprintf(tw, "  ID\tSEV\tSTATUS\tNODE\tVERDICT\tTITLE\n")
	for _, inc := range items {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			cleanTerm(inc.ID),
			severityBadge(st, cleanTerm(string(inc.Severity))),
			cleanTerm(inc.Status),
			cleanTerm(nonEmptyStr(inc.NodeID, "-")),
			cleanTerm(nonEmptyStr(string(inc.Verdict), "-")),
			truncate(cleanTerm(inc.Title), 56))
	}
	_ = tw.Flush()
	fmt.Fprintln(os.Stdout, st.dim("  Use 'vigil resolve <id>' or 'vigil mute <id>' to act on an incident."))
	return nil
}

func runRemoteVulns(hubFlag string, args []string) error {
	var (
		jsonOut bool
		doScan  bool
		nodeID  string
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil vulns [--node <id>] [--scan] [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "List OSV.dev + CISA KEV vulnerability findings from the connected Vigil Hub. Alias: vigil cve.")
			return nil
		case a == "--json":
			jsonOut = true
		case a == "--scan":
			doScan = true
		case a == "--node" || a == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", a)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "--node="))
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil vulns [--node <id>] [--scan] [--json])", a)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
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

	st := newStyler(os.Stdout)
	st.header(os.Stdout, fmt.Sprintf("vulnerabilities · %s (%d)", cleanTerm(prof.Name), len(vulns)))
	if len(vulns) == 0 {
		st.ok(os.Stdout, "No vulnerabilities found.")
		return nil
	}

	tw := newTable(os.Stdout)
	fmt.Fprintf(tw, "  CVE\tPKG\tNODE\tCVSS\tFLAGS\tSTATUS\tFIX\n")
	for _, v := range vulns {
		var flags []string
		if v.KEV {
			flags = append(flags, st.red("KEV"))
		}
		if v.Exposed {
			flags = append(flags, st.yellow("EXPOSED"))
		}
		flagStr := "-"
		if len(flags) > 0 {
			flagStr = strings.Join(flags, ",")
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%.1f\t%s\t%s\t%s\n",
			cleanTerm(v.CVE),
			truncate(cleanTerm(v.Pkg), 24),
			cleanTerm(nonEmptyStr(v.NodeID, "-")),
			v.CVSS,
			flagStr,
			cleanTerm(nonEmptyStr(v.Status, core.VulnStatusOpen)),
			cleanTerm(nonEmptyStr(v.PatchVersion, "-")))
	}
	_ = tw.Flush()
	return nil
}

func runRemoteCron(hubFlag string, args []string) error {
	var (
		jsonOut        bool
		suspiciousOnly bool
		nodeID         string
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil cron [--node <id>] [--suspicious] [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "List cron jobs and systemd timers from the connected Vigil Hub. Aliases: vigil crons, vigil timers.")
			return nil
		case a == "--json":
			jsonOut = true
		case a == "--suspicious" || a == "-s":
			suspiciousOnly = true
		case a == "--node" || a == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", a)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "--node="))
		case strings.HasPrefix(a, "-n="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "-n="))
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil cron [--node <id>] [--suspicious] [--json])", a)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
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

	st := newStyler(os.Stdout)
	subtitle := fmt.Sprintf("cron & timers · %s", cleanTerm(prof.Name))
	if nodeID != "" {
		subtitle += "/" + cleanTerm(nodeID)
	}
	if suspiciousOnly {
		subtitle += " · suspicious"
	}
	st.header(os.Stdout, subtitle)

	if len(items) == 0 {
		if suspiciousOnly {
			st.ok(os.Stdout, "No suspicious cron jobs or systemd timers found.")
		} else {
			st.ok(os.Stdout, "No cron jobs or systemd timers found.")
		}
		fmt.Fprintf(os.Stdout, "  %d jobs (%d suspicious)\n", len(items), suspCount)
		return nil
	}

	tw := newTable(os.Stdout)
	fmt.Fprintf(tw, "  NODE\tKIND\tSCHEDULE\tUSER\tRISK\tCOMMAND\n")
	for _, j := range items {
		riskCol := st.dim("ok")
		if j.Suspicious {
			reason := cleanTerm(strings.TrimSpace(j.RiskReason))
			if reason != "" {
				riskCol = st.red("RISK: " + truncate(reason, 28))
			} else {
				riskCol = st.red("RISK")
			}
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			cleanTerm(nonEmptyStr(j.NodeID, "-")),
			cleanTerm(nonEmptyStr(j.Kind, "cron")),
			cleanTerm(nonEmptyStr(j.Schedule, "-")),
			cleanTerm(nonEmptyStr(j.User, "-")),
			riskCol,
			truncate(cleanTerm(nonEmptyStr(j.Command, "-")), 64))
	}
	_ = tw.Flush()
	fmt.Fprintf(os.Stdout, "  %d jobs (%d suspicious)\n", len(items), suspCount)
	return nil
}

func runRemoteClean(hubFlag string, args []string) error {
	var (
		nodeID  string
		autoYes bool
		jsonOut bool
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil clean [node] [--node <id>] [--yes|-y] [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Run Smart Disk & Cache Hygiene analysis on a remote Hub/node and optionally execute safe cleanup.")
			return nil
		case a == "--yes" || a == "-y":
			autoYes = true
		case a == "--json":
			jsonOut = true
		case a == "--node" || a == "-n":
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", a)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "--node="))
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q (usage: vigil clean [node] [--yes] [--json])", a)
		default:
			if nodeID != "" {
				return fmt.Errorf("unexpected extra argument %q", a)
			}
			nodeID = strings.TrimSpace(a)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	st := newStyler(os.Stdout)
	if !jsonOut {
		targetLabel := prof.Name
		if nodeID != "" {
			targetLabel = prof.Name + "/" + nodeID
		}
		st.info(os.Stdout, "Analyzing disk & safe cache candidates on %s...", cleanTerm(targetLabel))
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
		st.header(os.Stdout, fmt.Sprintf("disk hygiene · %s (%s)", cleanTerm(nonEmptyStr(rep.NodeID, prof.Name)), cleanTerm(rep.Mount)))
		if rep.DiskUsedPct > 0 || rep.DiskFreeMB > 0 {
			fmt.Fprintf(os.Stdout, "  Root Disk (%s): %.1f%% used · %.0f MiB free\n", cleanTerm(rep.Mount), rep.DiskUsedPct, rep.DiskFreeMB)
		}
		if rep.Summary != "" {
			fmt.Fprintf(os.Stdout, "  %s\n", cleanTermMultiline(rep.Summary))
		}
		if len(rep.Candidates) > 0 {
			st.section(os.Stdout, fmt.Sprintf("Reclaimable Candidates (%.1f MiB total)", rep.TotalReclaimMB))
			tw := newTable(os.Stdout)
			fmt.Fprintf(tw, "  CATEGORY\tTARGET\tSIZE\tSAFETY\n")
			for _, c := range rep.Candidates {
				badge := st.green("SAFE")
				if !c.Safe {
					badge = st.yellow("REVIEW")
				}
				sizeStr := "-"
				if c.ReclaimableMB > 0 {
					sizeStr = fmt.Sprintf("%.1f MiB", c.ReclaimableMB)
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", cleanTerm(c.Category), cleanTerm(c.Target), sizeStr, badge)
			}
			_ = tw.Flush()
		}
		if len(rep.ProtectedDirs) > 0 {
			st.section(os.Stdout, "Protected Data Directories (untouched)")
			for _, d := range rep.ProtectedDirs {
				fmt.Fprintf(os.Stdout, "  %s %s\n", st.dim("•"), cleanTerm(d))
			}
		}
		if len(rep.Candidates) == 0 && rep.ProposedPlan != "" {
			st.section(os.Stdout, "Proposed Plan")
			fmt.Fprintln(os.Stdout, cleanTermMultiline(rep.ProposedPlan))
		}
	}

	if rep.CanResolve && rep.IncidentID != "" {
		execute := false
		if autoYes {
			execute = true
		} else if !jsonOut && isInteractiveTTY() {
			fmt.Fprintln(os.Stdout)
			execute = promptYesNo(fmt.Sprintf("Execute safe cleanup now (%.1f MiB)? [y/N]: ", rep.TotalReclaimMB), false)
		} else if !jsonOut {
			st.info(os.Stdout, "Pass --yes or run 'vigil resolve %s' to execute safe cleanup.", cleanTerm(rep.IncidentID))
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
			st.ok(os.Stdout, "%s", cleanTerm(nonEmptyStr(resp.Message, fmt.Sprintf("Cleanup executed (incident %s: %s)", resp.ID, resp.Status))))
			return nil
		} else if !jsonOut && isInteractiveTTY() {
			st.info(os.Stdout, "Skipped execution (run 'vigil resolve %s' anytime).", cleanTerm(rep.IncidentID))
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

func runRemoteAsk(hubFlag string, args []string) error {
	var (
		nodeID string
		parts  []string
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--" && len(parts) == 0:
			parts = append(parts, args[i+1:]...)
			i = len(args)
		case isHelpFlag(a) && len(parts) == 0:
			fmt.Fprintln(os.Stdout, "Usage: vigil ask [--node <id>] [node] <question...>")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Ask the Vigil AI sentinel a read-only operational or security question.")
			return nil
		case (a == "--node" || a == "-n") && len(parts) == 0:
			if i+1 >= len(args) {
				return fmt.Errorf("flag %s requires a node ID", a)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--node=") && len(parts) == 0:
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "--node="))
		default:
			parts = append(parts, a)
		}
	}

	if len(parts) == 0 {
		return errors.New("usage: vigil ask [--node <id>] [node] <question...>")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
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

	st := newStyler(os.Stdout)
	target := prof.Name
	if nodeID != "" {
		target = prof.Name + "/" + nodeID
	}
	st.header(os.Stdout, "ask · "+cleanTerm(target))
	fmt.Fprintln(os.Stdout, cleanTermMultiline(strings.TrimSpace(ans)))
	return nil
}

func runRemoteResolve(hubFlag string, args []string) error {
	if len(args) == 0 || isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil resolve <incident-id>")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Approve and execute remediation for an open incident on the connected Hub. Alias: vigil approve.")
		if len(args) == 0 {
			return errors.New("incident ID is required")
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected extra argument %q (usage: vigil resolve <incident-id>)", args[1])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, _, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	resp, err := cli.ResolveIncident(ctx, args[0])
	if err != nil {
		return err
	}
	st := newStyler(os.Stdout)
	st.ok(os.Stdout, "%s", cleanTerm(nonEmptyStr(resp.Message, fmt.Sprintf("Resolved incident %s (%s)", resp.ID, resp.Status))))
	return nil
}

func runRemoteMute(hubFlag string, args []string) error {
	if len(args) == 0 || isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil mute <incident-id>")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Mute an incident on the connected Vigil Hub.")
		if len(args) == 0 {
			return errors.New("incident ID is required")
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected extra argument %q (usage: vigil mute <incident-id>)", args[1])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, _, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.MuteIncident(ctx, args[0]); err != nil {
		return err
	}
	st := newStyler(os.Stdout)
	st.ok(os.Stdout, "Muted incident %s", cleanTerm(args[0]))
	return nil
}

func runRemoteScan(hubFlag string, args []string) error {
	nodeID, helped, err := parseOptionalNodeArg("scan", "Trigger immediate deterministic security & survival scan on the connected Hub.", args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.TriggerScan(ctx, nodeID); err != nil {
		return err
	}
	st := newStyler(os.Stdout)
	target := prof.Name
	if nodeID != "" {
		target = prof.Name + "/" + nodeID
	}
	st.ok(os.Stdout, "Scan completed on %s", cleanTerm(target))
	return nil
}

func runRemoteHunt(hubFlag string, args []string) error {
	nodeID, helped, err := parseOptionalNodeArg("hunt", "Trigger AI threat hunt on the connected Hub.", args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	inc, err := cli.TriggerHunt(ctx, nodeID)
	if err != nil {
		return err
	}
	st := newStyler(os.Stdout)
	if inc == nil {
		st.ok(os.Stdout, "Threat hunt completed on %s — no new threats detected.", cleanTerm(prof.Name))
		return nil
	}
	st.header(os.Stdout, fmt.Sprintf("threat hunt · %s (%s)", cleanTerm(prof.Name), cleanTerm(inc.ID)))
	fmt.Fprintf(os.Stdout, "  %s  %s (%s)\n", severityBadge(st, cleanTerm(string(inc.Severity))), st.bold(cleanTerm(inc.Title)), cleanTerm(string(inc.Verdict)))
	if inc.Summary != "" {
		fmt.Fprintf(os.Stdout, "  %s\n", cleanTermMultiline(inc.Summary))
	}
	return nil
}

func runRemoteUndo(hubFlag string, args []string) error {
	if len(args) == 0 || isHelpFlag(args[0]) {
		fmt.Fprintln(os.Stdout, "Usage: vigil undo <action-id>")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Revert a journaled remediation action on the connected Vigil Hub.")
		if len(args) == 0 {
			return errors.New("action ID is required")
		}
		return nil
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected extra argument %q (usage: vigil undo <action-id>)", args[1])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.UndoAudit(ctx, args[0]); err != nil {
		return err
	}
	st := newStyler(os.Stdout)
	st.ok(os.Stdout, "Reverted action %s on %s", cleanTerm(args[0]), cleanTerm(prof.Name))
	return nil
}

func runRemoteNodes(hubFlag string, args []string) error {
	jsonOut := false
	for _, a := range args {
		switch strings.TrimSpace(a) {
		case "-h", "--help", "-help":
			fmt.Fprintln(os.Stdout, "Usage: vigil nodes [ls] [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "List fleet nodes enrolled on the connected Vigil Hub.")
			fmt.Fprintln(os.Stdout, "On a Linux Hub host, local subcommands also include: re-pin, unquarantine, set-cloud.")
			return nil
		case "ls", "list":
		case "--json":
			jsonOut = true
		default:
			return fmt.Errorf("unknown argument %q (usage: vigil nodes [ls] [--json])", a)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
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

	st := newStyler(os.Stdout)
	st.header(os.Stdout, fmt.Sprintf("fleet nodes · %s (%d)", cleanTerm(prof.Name), len(nodes)))
	if len(nodes) == 0 {
		st.info(os.Stdout, "No remote nodes enrolled (Hub may be running in solo mode).")
		return nil
	}
	tw := newTable(os.Stdout)
	fmt.Fprintf(tw, "  ID\tNAME\tSTATUS\tUPTIME\tADDR\tCLOUD\n")
	for _, n := range nodes {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			cleanTerm(n.ID),
			cleanTerm(nonEmptyStr(n.Name, n.ID)),
			formatNodeStatus(st, n.Status),
			formatUptimeShort(n.UptimeSec),
			cleanTerm(nonEmptyStr(n.RemoteAddr, "-")),
			cleanTerm(nonEmptyStr(n.CloudProvider, "-")))
	}
	_ = tw.Flush()
	return nil
}

func runRemoteWork(hubFlag string, args []string) error {
	minutes := 30
	if len(args) > 0 {
		if isHelpFlag(args[0]) {
			fmt.Fprintln(os.Stdout, "Usage: vigil work [duration]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Open a quiet deploy/maintenance window on the connected Vigil Hub (default 30m).")
			return nil
		}
		if len(args) > 1 {
			return fmt.Errorf("unexpected extra argument %q (usage: vigil work [duration])", args[1])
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

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	if err := cli.SetWorkWindow(ctx, minutes); err != nil {
		return err
	}
	st := newStyler(os.Stdout)
	st.ok(os.Stdout, "Maintenance window active for %dm on %s", minutes, cleanTerm(prof.Name))
	return nil
}

func runRemoteAutonomy(hubFlag string, args []string) error {
	action, helped, err := parseAutonomyArgs(args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	st := newStyler(os.Stdout)
	if action == "status" {
		enabled, err := cli.GetAutonomousMode(ctx)
		if err != nil {
			return err
		}
		if enabled {
			st.ok(os.Stdout, "Autonomous Sentinel Mode: ON on %s", cleanTerm(prof.Name))
		} else {
			st.info(os.Stdout, "Autonomous Sentinel Mode: OFF (Supervised) on %s", cleanTerm(prof.Name))
		}
		return nil
	}

	want := action == "on"
	enabled, err := cli.SetAutonomousMode(ctx, want)
	if err != nil {
		return err
	}
	if enabled {
		st.ok(os.Stdout, "Autonomous Sentinel Mode ENABLED on %s", cleanTerm(prof.Name))
	} else {
		st.info(os.Stdout, "Autonomous Sentinel Mode DISABLED (Supervised) on %s", cleanTerm(prof.Name))
	}
	return nil
}

func runRemoteAIMode(hubFlag string, args []string) error {
	mode, helped, err := parseAIModeArgs(args)
	if helped || err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cli, prof, err := openRemoteClient(ctx, hubFlag)
	if err != nil {
		return err
	}
	defer func() { _ = cli.Close() }()

	st := newStyler(os.Stdout)
	if mode == "status" {
		cur, err := cli.GetAIMode(ctx)
		if err != nil {
			return err
		}
		if cur == "" {
			cur = core.AIModeBalanced
		}
		st.info(os.Stdout, "AI coverage mode on %s: %s", cleanTerm(prof.Name), cur)
		return nil
	}

	applied, err := cli.SetAIMode(ctx, mode)
	if err != nil {
		return err
	}
	st.ok(os.Stdout, "AI coverage mode set to %s on %s", applied, cleanTerm(prof.Name))
	return nil
}

func parseOptionalNodeArg(cmd, summary string, args []string) (nodeID string, helped bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintf(os.Stdout, "Usage: vigil %s [--node <id>]\n\n%s\n", cmd, summary)
			return "", true, nil
		case a == "--node" || a == "-n":
			if i+1 >= len(args) {
				return "", false, fmt.Errorf("flag %s requires a node ID", a)
			}
			nodeID = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--node="):
			nodeID = strings.TrimSpace(strings.TrimPrefix(a, "--node="))
		case strings.HasPrefix(a, "-"):
			return "", false, fmt.Errorf("unknown argument %q (usage: vigil %s [--node <id>])", a, cmd)
		default:
			if nodeID != "" {
				return "", false, fmt.Errorf("unexpected extra argument %q", a)
			}
			nodeID = strings.TrimSpace(a)
		}
	}
	return nodeID, false, nil
}

func nonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func formatNodeStatus(st styler, status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.NodeStatusOnline:
		return st.green("online")
	case core.NodeStatusTampered:
		return st.red("tampered")
	case core.NodeStatusOffline:
		return st.yellow("offline")
	default:
		return st.dim(cleanTerm(nonEmptyStr(status, "unknown")))
	}
}

func formatUptimeShort(sec int64) string {
	if sec <= 0 {
		return "-"
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd%dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	default:
		return fmt.Sprintf("%dm", m)
	}
}
