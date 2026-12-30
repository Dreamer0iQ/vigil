//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/store"
	"vigil/internal/telegram"
	"vigil/internal/tui"
)

const systemdUnitPath = "/etc/systemd/system/vigil.service"

// Testable hooks for systemd lifecycle and Telegram pairing in setup.go.
var (
	setupIsRootFn        = app.IsRoot
	setupServiceActiveFn = func() bool {
		if _, err := exec.LookPath("systemctl"); err != nil {
			return false
		}
		return exec.Command("systemctl", "is-active", "--quiet", "vigil").Run() == nil
	}
	setupSystemctlFn = func(args ...string) ([]byte, error) {
		return exec.Command("systemctl", args...).CombinedOutput()
	}
	setupWriteUnitFileFn = func(path string, data []byte) error {
		// #nosec G306 -- systemd unit files in /etc/systemd/system require 0644 permissions
		return os.WriteFile(path, data, 0o644)
	}
	setupWaitForPairedChatIDFn = telegram.WaitForPairedChatID
	setupIsStdinTTYFn          = isStdinTTY
)

func normalizeSetupDBDriver(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case "sqlite", "sqlite3":
		return "sqlite", nil
	case "postgres", "postgresql", "pg":
		return "postgres", nil
	default:
		return "", fmt.Errorf("invalid --db-driver %q (expected sqlite or postgres)", raw)
	}
}

// writeSecretFileAtomic writes a secret file atomically (CreateTemp + Chmod 0600 + Sync + Rename)
// inside a 0700 parent directory so pre-existing loose permissions are tightened and symlinks
// cannot redirect writes.
func writeSecretFileAtomic(targetPath string, data []byte) error {
	cleanPath := filepath.Clean(targetPath)
	dir := filepath.Dir(cleanPath)
	// #nosec G703 -- secret path derived from operator-configured DataDir/KeyPath
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// #nosec G302,G703 -- tighten existing parent directory permissions to 0700 (owner rwx required for dir traversal)
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vigil-secret-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		// #nosec G703 -- cleanup temp file created in operator-configured secret dir
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		// #nosec G703 -- cleanup temp file created in operator-configured secret dir
		_ = os.Remove(tmpName)
		return err
	}
	// #nosec G703 -- atomic rename into operator-configured secret path
	if err := os.Rename(tmpName, cleanPath); err != nil {
		// #nosec G703 -- cleanup temp file created in operator-configured secret dir
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func runSetup(cfgPath string, args []string) error {
	st := cli.NewStyler(os.Stdout)
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)

	roleFlag := fs.String("role", "", "Operating role: solo, hub, or node")
	joinURL := fs.String("join", "", "Hub URL to join (implies --role node)")
	hubURL := fs.String("hub", "", "Alias for --join (Hub URL to join; implies --role node)")
	joinToken := fs.String("token", "", "One-time node join token (or env VIGIL_JOIN_TOKEN)")
	hubFP := fs.String("hub-fp", "", "Pinned Hub Ed25519 SHA256 fingerprint (optional; TOFU if empty)")
	tlsFP := fs.String("tls-fp", "", "Pinned Hub Auto-TLS CA/cert SHA256 fingerprint (optional; blocks TOFU MITM before first dial)")
	nodeName := fs.String("node-name", "", "Node display name/ID (defaults to hostname)")

	dbDriver := fs.String("db-driver", "", "Database driver: sqlite or postgres (default: sqlite for solo, postgres for hub)")
	dbPath := fs.String("db-path", "", "SQLite database file path (implies --db-driver sqlite; default <data_dir>/vigil.db)")
	dbURL := fs.String("db-url", "", "PostgreSQL connection URL/DSN (implies --db-driver postgres; solo/hub only)")
	dbHost := fs.String("db-host", "", "PostgreSQL host (default 127.0.0.1)")
	dbPort := fs.Int("db-port", 0, "PostgreSQL port (default 5432)")
	dbUser := fs.String("db-user", "", "PostgreSQL user (default vigil)")
	dbPass := fs.String("db-pass", "", "PostgreSQL password")
	dbName := fs.String("db-name", "", "PostgreSQL database name (default vigil)")
	dbSSLMode := fs.String("db-sslmode", "", "PostgreSQL sslmode (default disable)")

	provider := fs.String("provider", "", "LLM preset: openrouter, deepseek, opencode, ollama, vllm, lmstudio, local, or custom")
	baseURL := fs.String("base-url", "", "LLM OpenAI-compatible base URL")
	model := fs.String("model", "", "LLM model identifier")
	apiKey := fs.String("api-key", "", "LLM API key")

	tgToken := fs.String("tg-token", "", "Telegram bot token")
	tgChatID := fs.Int64("tg-chat-id", 0, "Authorized Telegram chat ID")
	tgLang := fs.String("tg-lang", "", "Telegram bot language: en or ru")

	webListen := fs.String("web-listen", "", "Web dashboard listen address (default 127.0.0.1:9090)")
	webToken := fs.String("web-token", "", "Web dashboard auth token (auto-generated if omitted)")
	hubListen := fs.String("hub-listen", "", "Hub WebSocket listen address (default 0.0.0.0:8443)")
	hubPublicURL := fs.String("hub-url", "", "Public/reachable Hub URL advertised to remote nodes (hub role, e.g. wss://hub.example.com:8443)")

	cloudProvider := fs.String("cloud-provider", "", "Cloud kill-switch provider: hetzner, proxmox, webhook, or none")
	cloudToken := fs.String("cloud-token", "", "Cloud API token")
	cloudEndpoint := fs.String("cloud-endpoint", "", "Cloud API endpoint URL")
	cloudInstanceID := fs.String("cloud-instance-id", "", "Cloud instance/VM ID")
	cloudWebhookURL := fs.String("cloud-webhook-url", "", "Cloud webhook URL")

	autoFreeze := fs.Bool("auto-freeze", false, "Allow SIGSTOP auto-freeze of non-interactive canary triggers")
	noSystemd := fs.Bool("no-systemd", false, "Skip writing /etc/systemd/system/vigil.service")
	startDaemon := fs.Bool("start", false, "Run systemctl daemon-reload && systemctl enable/restart vigil after saving config (defaults to true with --join)")
	nonInteractive := fs.Bool("non-interactive", false, "Skip all interactive prompts (use flags and defaults)")

	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stdout, "Usage: vigil setup [flags]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Configure vigil interactively or via flags and generate a hardened systemd unit.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fs.SetOutput(os.Stdout)
			fs.PrintDefaults()
			return nil
		}
		return err
	}

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	autoFreezeSet := visited["auto-freeze"]

	if strings.TrimSpace(*joinURL) == "" && strings.TrimSpace(*hubURL) != "" {
		*joinURL = strings.TrimSpace(*hubURL)
	}

	// Validate DB flag combinations upfront before touching config or stopping any daemon.
	normDriver, err := normalizeSetupDBDriver(*dbDriver)
	if err != nil {
		return err
	}
	anyPGFieldFlag := visited["db-host"] || visited["db-port"] ||
		visited["db-user"] || visited["db-pass"] || visited["db-name"] || visited["db-sslmode"]
	anyPGFlag := visited["db-url"] || anyPGFieldFlag
	if visited["db-path"] && anyPGFlag {
		return errors.New("--db-path cannot be combined with PostgreSQL flags (--db-url/--db-host/--db-port/--db-user/--db-pass/--db-name/--db-sslmode)")
	}
	if normDriver == "sqlite" && anyPGFlag {
		return errors.New("--db-driver sqlite cannot be combined with PostgreSQL flags (--db-url/--db-host/--db-port/--db-user/--db-pass/--db-name/--db-sslmode)")
	}
	if normDriver == "postgres" && visited["db-path"] {
		return errors.New("--db-driver postgres cannot be combined with --db-path")
	}

	interactive := shouldRunInteractive(setupIsStdinTTYFn(), *nonInteractive, visited)
	var reader *bufio.Reader
	if interactive {
		reader = bufio.NewReader(os.Stdin)
	}

	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if !exists {
		cfg.DataDir = app.DefaultDataDirForConfig(cfgPath)
	}

	st.Header(os.Stdout, "setup")

	// Determine role.
	role := strings.ToLower(strings.TrimSpace(*roleFlag))
	if *joinURL != "" {
		role = string(core.RoleNode)
	}
	if role == "" && interactive {
		role = promptDefault(reader, "Role (solo / hub / node)", string(cfg.Role))
	}
	if role == "" {
		role = string(cfg.Role)
	}
	switch core.Role(role) {
	case core.RoleSolo, core.RoleHub, core.RoleNode:
		cfg.Role = core.Role(role)
	default:
		return fmt.Errorf("invalid role %q (expected solo, hub, or node)", role)
	}

	if *nodeName != "" {
		cfg.NodeName = strings.TrimSpace(*nodeName)
	} else if cfg.NodeName == "" {
		hn, _ := os.Hostname()
		if hn == "" {
			hn = "local"
		}
		cfg.NodeName = hn
	}

	if autoFreezeSet {
		cfg.Security.AutoFreezeEnabled = *autoFreeze
	}

	// Auto-detect owner SSH public key fingerprints (including SUDO_USER home).
	sshFiles := detectAuthorizedKeysFiles()
	fps := parseSSHAuthorizedKeysFiles(sshFiles)
	if len(fps) > 0 {
		cfg.Security.OwnerSSHFingerprints = mergeUnique(cfg.Security.OwnerSSHFingerprints, fps)
		st.OK(os.Stdout, "captured %d owner SSH key fingerprint(s)", len(fps))
	}

	// Track whether we stopped a running vigil.service before mutating /etc/vigil or keys/*
	// so reconfiguring an active daemon never triggers a self-tamper MAYDAY alert.
	stoppedActiveService := false
	stopActiveServiceBeforeMutate := func() {
		if stoppedActiveService || !setupIsRootFn() || *noSystemd {
			return
		}
		if setupServiceActiveFn() {
			st.Info(os.Stdout, "stopping active vigil.service before updating config and keys...")
			if out, sErr := setupSystemctlFn("stop", "vigil"); sErr != nil {
				st.Warn(os.Stdout, "systemctl stop vigil failed: %v (%s)", sErr, strings.TrimSpace(string(out)))
			} else {
				stoppedActiveService = true
			}
		}
	}

	if cfg.Role == core.RoleNode {
		if strings.TrimSpace(*joinURL) != "" {
			cfg.Hub.URL = strings.TrimSpace(*joinURL)
		} else if interactive && cfg.Hub.URL == "" {
			cfg.Hub.URL = promptDefault(reader, "Hub URL (e.g. https://hub.example.com:8443)", "")
		}
		if strings.TrimSpace(*hubFP) != "" {
			cfg.Hub.PinnedHubFP = strings.TrimSpace(*hubFP)
		}
		if strings.TrimSpace(*tlsFP) != "" {
			normTLSFP, fpErr := hub.NormalizeCertFingerprint(*tlsFP)
			if fpErr != nil {
				return fmt.Errorf("invalid --tls-fp: %w", fpErr)
			}
			cfg.Hub.HubTLSCertFP = normTLSFP
		}
		if cfg.Hub.URL == "" {
			return errors.New("node role requires --join <hub_url>")
		}

		// Read join token from --token, VIGIL_JOIN_TOKEN env var, or interactive secret prompt.
		tok := strings.TrimSpace(*joinToken)
		if tok == "" {
			tok = strings.TrimSpace(os.Getenv("VIGIL_JOIN_TOKEN"))
		}
		if tok == "" && interactive {
			tok = promptSecret(reader, os.Stdout, "One-time join token (optional if already enrolled)", false)
		}

		// Stop any active daemon BEFORE creating/writing keys/* or config.yaml.
		stopActiveServiceBeforeMutate()

		// Pre-generate node Ed25519 keypair.
		kPath := app.NodeKeyPath(cfg)
		cfg.Hub.KeyPath = kPath
		pub, _, err := hub.LoadOrCreateKeyPair(kPath)
		if err != nil {
			return fmt.Errorf("create node keypair: %w", err)
		}
		st.OK(os.Stdout, "node keypair ready %s", hub.PubKeyFingerprint(pub))

		// Persist pre-pinned Hub TLS CA/cert fingerprint atomically (0600) before first dial so
		// TOFU join-token MITM is blocked from the very first TLS handshake.
		if strings.TrimSpace(cfg.Hub.HubTLSCertFP) != "" {
			tlsFPPath := filepath.Clean(filepath.Join(filepath.Dir(kPath), "hub_tls_fp"))
			if err := writeSecretFileAtomic(tlsFPPath, []byte(strings.TrimSpace(cfg.Hub.HubTLSCertFP)+"\n")); err != nil {
				return fmt.Errorf("save hub TLS fingerprint: %w", err)
			}
			st.OK(os.Stdout, "hub TLS CA fingerprint pinned %s", cfg.Hub.HubTLSCertFP)
		}

		// Persist join token atomically with 0600 permissions if supplied.
		if tok != "" {
			tPath := filepath.Clean(app.JoinTokenPath(cfg))
			if err := writeSecretFileAtomic(tPath, []byte(tok+"\n")); err != nil {
				return fmt.Errorf("save join token: %w", err)
			}
			st.OK(os.Stdout, "join token saved to %s (0600)", tPath)
		}
	} else {
		// Brain roles: solo or hub — configure SQLite (default for solo) or PostgreSQL 16 (default for hub).
		if normDriver != "" {
			cfg.Database.Driver = normDriver
			if normDriver == "sqlite" {
				cfg.Database.DSN = ""
			}
		} else if visited["db-path"] {
			cfg.Database.Driver = "sqlite"
			cfg.Database.DSN = ""
		} else if anyPGFlag {
			cfg.Database.Driver = "postgres"
		}

		if visited["db-path"] {
			cfg.Database.Path = strings.TrimSpace(*dbPath)
		}
		if visited["db-url"] {
			cfg.Database.DSN = strings.TrimSpace(*dbURL)
		} else if anyPGFieldFlag {
			// Explicit component flags override any previously persisted DSN.
			cfg.Database.DSN = ""
		}
		if visited["db-host"] {
			cfg.Database.Host = strings.TrimSpace(*dbHost)
		}
		if visited["db-port"] && *dbPort > 0 {
			cfg.Database.Port = *dbPort
		}
		if visited["db-user"] {
			cfg.Database.User = strings.TrimSpace(*dbUser)
		}
		if visited["db-pass"] {
			cfg.Database.Password = *dbPass
		}
		if visited["db-name"] {
			cfg.Database.Name = strings.TrimSpace(*dbName)
		}
		if visited["db-sslmode"] {
			cfg.Database.SSLMode = strings.TrimSpace(*dbSSLMode)
		}

		anyDBFlag := visited["db-driver"] || visited["db-path"] || anyPGFlag
		if interactive && !anyDBFlag {
			defaultDriver := cfg.EffectiveDBDriver()
			if defaultDriver == "" {
				defaultDriver = "sqlite"
			}
			chosenRaw := promptDefault(reader, "Database driver (sqlite / postgres)", defaultDriver)
			chosenDriver, dErr := normalizeSetupDBDriver(chosenRaw)
			if dErr != nil {
				return dErr
			}
			if chosenDriver == "" {
				chosenDriver = defaultDriver
			}
			cfg.Database.Driver = chosenDriver
			if chosenDriver == "sqlite" {
				cfg.Database.DSN = ""
				cfg.Database.Path = promptDefault(reader, "SQLite database path", cfg.EffectiveDBPath())
			} else {
				// Never echo raw cfg.Database.DSN (may contain plaintext password).
				// Display RedactedDSN() and read any new DSN without echo via promptSecret.
				keepExistingDSN := false
				if cfg.Database.DSN != "" {
					st.Info(os.Stdout, "existing PostgreSQL DSN: %s", cfg.Database.RedactedDSN())
					keepAns := strings.ToLower(promptDefault(reader, "Keep existing PostgreSQL DSN? (y/n)", "y"))
					keepExistingDSN = keepAns == "y" || keepAns == "yes"
				}
				if !keepExistingDSN {
					dsnInput := promptSecret(reader, os.Stdout, "PostgreSQL URL/DSN (enter to configure host/port/user fields)", false)
					if strings.TrimSpace(dsnInput) != "" {
						cfg.Database.DSN = strings.TrimSpace(dsnInput)
					} else {
						cfg.Database.DSN = ""
						cfg.Database.Host = promptDefault(reader, "PostgreSQL host", nonEmpty(cfg.Database.Host, "127.0.0.1"))
						portStr := promptDefault(reader, "PostgreSQL port", strconv.Itoa(nonZeroPort(cfg.Database.Port, 5432)))
						if p, pErr := strconv.Atoi(strings.TrimSpace(portStr)); pErr == nil && p > 0 {
							cfg.Database.Port = p
						}
						cfg.Database.User = promptDefault(reader, "PostgreSQL user", nonEmpty(cfg.Database.User, "vigil"))
						passInput := promptSecret(reader, os.Stdout, "PostgreSQL password", cfg.Database.Password != "")
						if passInput != "" {
							cfg.Database.Password = passInput
						}
						cfg.Database.Name = promptDefault(reader, "PostgreSQL database", nonEmpty(cfg.Database.Name, "vigil"))
						cfg.Database.SSLMode = promptDefault(reader, "PostgreSQL sslmode", nonEmpty(cfg.Database.SSLMode, "disable"))
					}
				}
			}
		}

		effectiveDriver := cfg.EffectiveDBDriver()
		if cfg.Role == core.RoleHub && effectiveDriver == "sqlite" {
			st.Warn(os.Stdout, "SQLite in hub role is suitable for small homelabs (<= ~10 nodes); PostgreSQL 16 is recommended for fleet scale")
		}

		if interactive {
			if effectiveDriver == "sqlite" {
				pCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				sqStore, sErr := store.OpenSQLite(pCtx, cfg.EffectiveDBPath())
				if sErr != nil {
					st.Warn(os.Stdout, "SQLite open/migrate failed (%s): %v", cfg.EffectiveDBPath(), sErr)
				} else {
					if pingErr := sqStore.Ping(pCtx); pingErr != nil {
						st.Warn(os.Stdout, "SQLite ping failed (%s): %v", cfg.EffectiveDBPath(), pingErr)
					} else {
						st.OK(os.Stdout, "SQLite database ready (%s, WAL mode)", cfg.EffectiveDBPath())
					}
					_ = sqStore.Close()
				}
				cancel()
			} else {
				testAns := strings.ToLower(promptDefault(reader, "Test PostgreSQL connection now? (y/n)", "y"))
				if testAns == "y" || testAns == "yes" {
					pCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					pgStore, pErr := store.Open(pCtx, cfg.Database.EffectiveDSN(), 2)
					if pErr != nil {
						st.Warn(os.Stdout, "PostgreSQL not reachable (%s): %v", cfg.Database.RedactedDSN(), pErr)
						pgHost := cfg.Database.Host
						pgPort := cfg.Database.Port
						pgUser := nonEmpty(cfg.Database.User, "vigil")
						pgDB := nonEmpty(cfg.Database.Name, "vigil")
						pgPass := cfg.Database.Password
						if cfg.Database.DSN != "" {
							if u, uErr := url.Parse(cfg.Database.DSN); uErr == nil {
								if h := u.Hostname(); h != "" {
									pgHost = h
								}
								if pStr := u.Port(); pStr != "" {
									if parsedPort, pErr2 := strconv.Atoi(pStr); pErr2 == nil && parsedPort > 0 {
										pgPort = parsedPort
									}
								}
								if u.User != nil {
									if un := u.User.Username(); un != "" {
										pgUser = un
									}
									if pw, hasPW := u.User.Password(); hasPW && pw != "" {
										pgPass = pw
									}
								}
								if dbp := strings.TrimPrefix(u.Path, "/"); dbp != "" {
									pgDB = dbp
								}
							}
						}
						if pgPort <= 0 || pgPort > 65535 {
							pgPort = 5432
						}
						isLocalPG := pgHost == "" || pgHost == "127.0.0.1" || strings.EqualFold(pgHost, "localhost")
						dockerCmdRedacted := fmt.Sprintf("docker run -d --name vigil-postgres --restart unless-stopped -e POSTGRES_USER=%s -e POSTGRES_PASSWORD='<your-password>' -e POSTGRES_DB=%s -p 127.0.0.1:%d:5432 -v vigil-pgdata:/var/lib/postgresql/data postgres:16-alpine", pgUser, pgDB, pgPort)
						if _, lookErr := exec.LookPath("docker"); lookErr == nil && isLocalPG && pgPass != "" {
							startPG := strings.ToLower(promptDefault(reader, "Start standalone PostgreSQL 16 Docker container now? (y/n)", "y"))
							if startPG == "y" || startPG == "yes" {
								validPGIdent := regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
								var out []byte
								var runErr error
								if !validPGIdent.MatchString(pgUser) || !validPGIdent.MatchString(pgDB) {
									runErr = fmt.Errorf("invalid PostgreSQL user or database identifier (allowed: [a-zA-Z0-9_-]{1,64})")
								} else {
									// #nosec G702 -- pgUser/pgDB validated against [a-zA-Z0-9_-]{1,64}, pgPort clamped to 1..65535, POSTGRES_* passed via Env
									dockerCmd := exec.Command("docker", "run", "-d", "--name", "vigil-postgres", "--restart", "unless-stopped",
										"-e", "POSTGRES_USER",
										"-e", "POSTGRES_PASSWORD",
										"-e", "POSTGRES_DB",
										"-p", fmt.Sprintf("127.0.0.1:%d:5432", pgPort),
										"-v", "vigil-pgdata:/var/lib/postgresql/data",
										"postgres:16-alpine")
									dockerCmd.Env = append(os.Environ(),
										"POSTGRES_USER="+pgUser,
										"POSTGRES_PASSWORD="+pgPass,
										"POSTGRES_DB="+pgDB,
									)
									out, runErr = dockerCmd.CombinedOutput()
									if runErr != nil && strings.Contains(strings.ToLower(string(out)), "already in use") {
										out, runErr = exec.Command("docker", "start", "vigil-postgres").CombinedOutput()
									}
								}
								if runErr != nil {
									st.Warn(os.Stdout, "failed to start vigil-postgres: %v (%s)", runErr, strings.TrimSpace(string(out)))
									st.Info(os.Stdout, "start manually: %s", dockerCmdRedacted)
								} else {
									st.OK(os.Stdout, "started standalone PostgreSQL 16 container (vigil-postgres on 127.0.0.1:%d); waiting for readiness…", pgPort)
									ready := false
									for attempt := 0; attempt < 10; attempt++ {
										time.Sleep(time.Second)
										rCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
										rs, rErr := store.Open(rCtx, cfg.Database.EffectiveDSN(), 2)
										if rErr == nil {
											if pingErr := rs.Ping(rCtx); pingErr == nil {
												ready = true
											}
											_ = rs.Close()
										}
										rCancel()
										if ready {
											break
										}
									}
									if ready {
										st.OK(os.Stdout, "PostgreSQL is ready (%s)", cfg.Database.RedactedDSN())
									} else {
										st.Warn(os.Stdout, "PostgreSQL container started but did not accept connections yet; check 'docker logs vigil-postgres'")
									}
								}
							} else {
								st.Info(os.Stdout, "start manually: %s", dockerCmdRedacted)
							}
						} else {
							st.Info(os.Stdout, "start standalone PostgreSQL 16: %s", dockerCmdRedacted)
						}
					} else {
						if pingErr := pgStore.Ping(pCtx); pingErr != nil {
							st.Warn(os.Stdout, "PostgreSQL ping failed (%s): %v", cfg.Database.RedactedDSN(), pingErr)
						} else {
							st.OK(os.Stdout, "PostgreSQL reachable (%s)", cfg.Database.RedactedDSN())
						}
						_ = pgStore.Close()
					}
					cancel()
				}
			}
		}

		// LLM provider setup.
		if *baseURL != "" {
			cfg.Provider.BaseURL = strings.TrimSpace(*baseURL)
		}
		if *provider != "" {
			if err := cfg.ApplyPreset(*provider); err != nil {
				return err
			}
		} else if interactive {
			choice := promptDefault(reader, "LLM provider preset (openrouter / deepseek / opencode / ollama / vllm / lmstudio / local / custom)", cfg.Provider.Preset)
			if err := cfg.ApplyPreset(choice); err != nil {
				return err
			}
		}
		if *baseURL != "" {
			cfg.Provider.BaseURL = strings.TrimSpace(*baseURL)
		} else if interactive && (strings.EqualFold(cfg.Provider.Preset, "custom") || isKeylessLocalLLMProvider(cfg.Provider)) {
			cfg.Provider.BaseURL = promptDefault(reader, "LLM Base URL (OpenAI-compatible /v1)", cfg.Provider.BaseURL)
		}
		if *model != "" {
			cfg.Provider.Model = strings.TrimSpace(*model)
		} else if interactive && (strings.EqualFold(cfg.Provider.Preset, "custom") || isKeylessLocalLLMProvider(cfg.Provider)) {
			cfg.Provider.Model = promptDefault(reader, "LLM Model name", cfg.Provider.Model)
		}
		if *apiKey != "" {
			cfg.Provider.APIKey = strings.TrimSpace(*apiKey)
		} else if interactive && cfg.Provider.APIKey == "" && !isKeylessLocalLLMProvider(cfg.Provider) {
			k := promptSecret(reader, os.Stdout, fmt.Sprintf("LLM API key for %s (enter to skip)", cfg.Provider.Preset), false)
			if k != "" {
				cfg.Provider.APIKey = k
			}
		}

		// Telegram setup.
		if *tgToken != "" {
			cfg.Telegram.BotToken = strings.TrimSpace(*tgToken)
		} else if interactive && cfg.Telegram.BotToken == "" {
			t := promptSecret(reader, os.Stdout, "Telegram bot token (enter to skip)", false)
			if t != "" {
				cfg.Telegram.BotToken = t
			}
		}
		if strings.TrimSpace(*tgLang) != "" {
			lang := strings.ToLower(strings.TrimSpace(*tgLang))
			if lang != "en" && lang != "ru" {
				return fmt.Errorf("invalid --tg-lang %q (expected en or ru)", *tgLang)
			}
			cfg.Telegram.Lang = lang
		} else if interactive && cfg.Telegram.BotToken != "" {
			lang := strings.ToLower(promptDefault(reader, "Telegram language (en / ru)", nonEmpty(cfg.Telegram.Lang, "en")))
			if lang == "en" || lang == "ru" {
				cfg.Telegram.Lang = lang
			}
		}

		if *tgChatID != 0 {
			cfg.Telegram.AllowedChatIDs = mergeChatID(cfg.Telegram.AllowedChatIDs, *tgChatID)
		} else if cfg.Telegram.BotToken != "" && len(cfg.Telegram.AllowedChatIDs) == 0 {
			if interactive {
				nonce, nErr := telegram.GeneratePairingNonce()
				if nErr != nil {
					st.Warn(os.Stdout, "could not generate Telegram pairing nonce: %v (set telegram.allowed_chat_ids later)", nErr)
				} else {
					st.Info(os.Stdout, "Send '/start %s' to your Telegram bot within 90s to capture your chat ID...", nonce)
					wCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
					id, name, wErr := setupWaitForPairedChatIDFn(wCtx, cfg.Telegram.BotToken, nonce)
					cancel()
					if wErr != nil {
						st.Warn(os.Stdout, "could not auto-detect Telegram chat ID: %v (set telegram.allowed_chat_ids later)", wErr)
					} else {
						safeName := tui.SanitizeTerminalText(name, false)
						confirmAns := strings.ToLower(strings.TrimSpace(promptDefault(
							reader,
							fmt.Sprintf("Authorize Telegram chat %d (%s)? [y/N]", id, safeName),
							"n",
						)))
						if confirmAns == "y" || confirmAns == "yes" {
							cfg.Telegram.AllowedChatIDs = mergeChatID(cfg.Telegram.AllowedChatIDs, id)
							st.OK(os.Stdout, "authorized Telegram chat %d (%s)", id, safeName)
						} else {
							st.Warn(os.Stdout, "Telegram chat %d (%s) not authorized — set telegram.allowed_chat_ids manually if needed", id, safeName)
						}
					}
				}
			} else {
				st.Warn(os.Stdout, "tg-token set without --tg-chat-id; run interactively or pass --tg-chat-id")
			}
		}

		// Web listen & auth token.
		if *webListen != "" {
			cfg.Web.Listen = strings.TrimSpace(*webListen)
		}
		if *webToken != "" {
			cfg.Web.AuthToken = strings.TrimSpace(*webToken)
		} else if strings.TrimSpace(cfg.Web.AuthToken) == "" {
			tok, err := app.GenerateHexToken(32)
			if err != nil {
				return fmt.Errorf("generate web token: %w", err)
			}
			cfg.Web.AuthToken = tok
			st.OK(os.Stdout, "generated 32-byte web auth token (run 'sudo vigil token' to view it)")
		}

		// Hub-specific listener, public URL & Ed25519 keypair.
		if cfg.Role == core.RoleHub {
			if *hubListen != "" {
				cfg.Hub.Listen = strings.TrimSpace(*hubListen)
			}
			if strings.TrimSpace(*hubPublicURL) != "" {
				cfg.Hub.URL = strings.TrimSpace(*hubPublicURL)
			} else if interactive && strings.TrimSpace(cfg.Hub.URL) == "" {
				u := promptDefault(reader, "Public Hub URL for remote nodes (e.g. wss://hub.example.com:8443)", "")
				if strings.TrimSpace(u) != "" {
					cfg.Hub.URL = strings.TrimSpace(u)
				}
			}
			if strings.TrimSpace(cfg.Hub.URL) != "" {
				st.OK(os.Stdout, "hub URL configured %s", cfg.Hub.URL)
			} else {
				st.Warn(os.Stdout, "hub.url is unset; pass --hub-url wss://<host>:8443 so /addnode generates reachable join commands")
			}
			stopActiveServiceBeforeMutate()
			hKeyPath := app.HubKeyPath(cfg)
			cfg.Hub.KeyPath = hKeyPath
			pub, _, err := hub.LoadOrCreateKeyPair(hKeyPath)
			if err != nil {
				return fmt.Errorf("create hub keypair: %w", err)
			}
			st.OK(os.Stdout, "hub keypair ready %s", hub.PubKeyFingerprint(pub))
		}
	}

	// Cloud kill-switch config (optional for any role).
	if *cloudProvider != "" {
		cfg.Cloud.Provider = strings.ToLower(strings.TrimSpace(*cloudProvider))
	}
	if *cloudToken != "" {
		cfg.Cloud.APIToken = strings.TrimSpace(*cloudToken)
	}
	if *cloudEndpoint != "" {
		cfg.Cloud.Endpoint = strings.TrimSpace(*cloudEndpoint)
	}
	if *cloudInstanceID != "" {
		cfg.Cloud.InstanceID = strings.TrimSpace(*cloudInstanceID)
	}
	if *cloudWebhookURL != "" {
		cfg.Cloud.WebhookURL = strings.TrimSpace(*cloudWebhookURL)
	}

	// Stop active vigil.service before writing /etc/vigil/config.yaml if not already stopped.
	stopActiveServiceBeforeMutate()

	if err := cfg.Save(cfgPath); err != nil {
		return err
	}
	st.OK(os.Stdout, "saved config %s (0600)", cfgPath)

	// Install hardened systemd unit when running as root.
	shouldStart := *startDaemon || (*joinURL != "" && !visited["start"]) || (stoppedActiveService && !visited["start"])
	if setupIsRootFn() && !*noSystemd {
		binPath, err := os.Executable()
		if err != nil || binPath == "" {
			binPath = "/usr/local/bin/vigil"
		}
		var extraRW []string
		if cfg.Role != core.RoleNode && cfg.EffectiveDBDriver() == "sqlite" {
			dbDir := filepath.Dir(cfg.EffectiveDBPath())
			if dbDir != "" && dbDir != "/var/lib/vigil" {
				extraRW = append(extraRW, dbDir)
			}
		}
		unit, uErr := renderSystemdUnitChecked(binPath, cfgPath, cfg.Role, extraRW...)
		if uErr != nil {
			st.Warn(os.Stdout, "refusing to write %s: %v", systemdUnitPath, uErr)
		} else if err := setupWriteUnitFileFn(systemdUnitPath, []byte(unit)); err != nil {
			st.Warn(os.Stdout, "failed to write %s: %v", systemdUnitPath, err)
		} else {
			st.OK(os.Stdout, "wrote hardened systemd unit %s", systemdUnitPath)
			if interactive && !shouldStart {
				ans := strings.ToLower(promptDefault(reader, "Enable and start vigil service now? (y/n)", "y"))
				shouldStart = ans == "y" || ans == "yes"
			}
			if shouldStart {
				if out, err := setupSystemctlFn("daemon-reload"); err != nil {
					st.Warn(os.Stdout, "systemctl daemon-reload failed: %v (%s)", err, strings.TrimSpace(string(out)))
				} else if out, err := setupSystemctlFn("enable", "vigil"); err != nil {
					st.Warn(os.Stdout, "systemctl enable vigil failed: %v (%s)", err, strings.TrimSpace(string(out)))
				} else if out, err := setupSystemctlFn("restart", "vigil"); err != nil {
					st.Warn(os.Stdout, "systemctl restart vigil failed: %v (%s)", err, strings.TrimSpace(string(out)))
				} else {
					st.OK(os.Stdout, "vigil service enabled and started")
				}
			} else {
				st.Info(os.Stdout, "enable with: systemctl daemon-reload && systemctl enable vigil && systemctl restart vigil")
			}
		}
	} else if !*noSystemd && !setupIsRootFn() {
		st.Info(os.Stdout, "skipping systemd unit (non-root); start with: vigil start -c %s", cfgPath)
	}

	if cfg.Role == core.RoleSolo || cfg.Role == core.RoleHub {
		listen := nonEmpty(strings.TrimSpace(cfg.Web.Listen), "127.0.0.1:9090")
		_, port, pErr := net.SplitHostPort(listen)
		if pErr != nil || port == "" {
			port = "9090"
		}
		st.Info(os.Stdout, "dashboard: http://%s (remote access: ssh -L %s:127.0.0.1:%s <user>@<server>)", listen, port, port)
		st.Info(os.Stdout, "view access token anytime with: sudo vigil token")
	}
	if cfg.Role == core.RoleHub {
		st.Info(os.Stdout, "add nodes via Telegram /addnode or Web UI (Nodes → Add Node)")
	}
	return nil
}

func systemdMemoryMaxForRole(role core.Role) string {
	switch role {
	case core.RoleNode:
		return "192M"
	case core.RoleHub, core.RoleSolo:
		return "512M"
	default:
		return "512M"
	}
}

func systemdGoMemLimitForRole(role core.Role) string {
	switch role {
	case core.RoleNode:
		return "128MiB"
	case core.RoleHub, core.RoleSolo:
		return "384MiB"
	default:
		return "384MiB"
	}
}

func validateAndAbsSystemdPath(label, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty systemd %s path", label)
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("systemd %s path contains control character or newline", label)
		}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve absolute systemd %s path: %w", label, err)
	}
	for _, r := range abs {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("resolved systemd %s path contains control character or newline", label)
		}
	}
	return abs, nil
}

func formatSystemdPathArg(p string) string {
	if strings.ContainsAny(p, " \t\"'\\") {
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(p)
		return `"` + escaped + `"`
	}
	return p
}

func renderSystemdUnitChecked(binPath, cfgPath string, role core.Role, extraRWPaths ...string) (string, error) {
	absBin, err := validateAndAbsSystemdPath("binary", binPath)
	if err != nil {
		return "", err
	}
	absCfg, err := validateAndAbsSystemdPath("config", cfgPath)
	if err != nil {
		return "", err
	}
	absCfgDir, err := validateAndAbsSystemdPath("config directory", filepath.Dir(absCfg))
	if err != nil {
		return "", err
	}

	rawRW := []string{"/var/lib/vigil", "/etc/vigil", "-/etc/ufw", "-/etc/nftables.conf", absCfgDir}
	for _, extra := range extraRWPaths {
		if strings.TrimSpace(extra) == "" {
			continue
		}
		absExtra, eErr := validateAndAbsSystemdPath("ReadWritePaths", extra)
		if eErr != nil {
			return "", eErr
		}
		rawRW = append(rawRW, absExtra)
	}
	uniqueRW := mergeUnique(rawRW, nil)
	formattedRW := make([]string, 0, len(uniqueRW))
	for _, p := range uniqueRW {
		formattedRW = append(formattedRW, formatSystemdPathArg(p))
	}

	memMax := systemdMemoryMaxForRole(role)
	goMemLimit := systemdGoMemLimitForRole(role)
	return fmt.Sprintf(`[Unit]
Description=vigil autonomous Linux security and survival sentinel
After=network-online.target postgresql.service docker.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/vigil/vigil.env
ExecStart=%s start --config %s
Restart=always
RestartSec=5
MemoryMax=%s
Environment=GOMEMLIMIT=%s
CPUQuota=15%%
OOMScoreAdjust=-500
NoNewPrivileges=false
ProtectSystem=full
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectClock=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
# Keep ProtectControlGroups=false so IntrusionCollector can use cgroup.freeze on compromised processes.
ProtectControlGroups=false
ReadWritePaths=%s
# Vigil must inspect the real host /tmp and /var/tmp for SUID drops, disk exhaustion, and forensic save_evidence.
PrivateTmp=false
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, formatSystemdPathArg(absBin), formatSystemdPathArg(absCfg), memMax, goMemLimit, strings.Join(formattedRW, " ")), nil
}

func renderSystemdUnit(binPath, cfgPath string, role core.Role, extraRWPaths ...string) string {
	unit, err := renderSystemdUnitChecked(binPath, cfgPath, role, extraRWPaths...)
	if err != nil {
		return ""
	}
	return unit
}

func detectAuthorizedKeysFiles() []string {
	home, _ := os.UserHomeDir()
	sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER"))
	return detectAuthorizedKeysFilesWithEnv(home, sudoUser, func(username string) string {
		if u, err := user.Lookup(username); err == nil && u != nil && strings.TrimSpace(u.HomeDir) != "" {
			return u.HomeDir
		}
		if username != "" && !strings.ContainsAny(username, "/\\") && username != "." && username != ".." {
			return filepath.Join("/home", username)
		}
		return ""
	})
}

func detectAuthorizedKeysFilesWithEnv(home, sudoUser string, lookupHome func(string) string) []string {
	var paths []string
	seen := map[string]struct{}{}
	add := func(p string) {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			return
		}
		if fi, err := os.Stat(clean); err == nil && !fi.IsDir() {
			seen[clean] = struct{}{}
			paths = append(paths, clean)
		}
	}
	if strings.TrimSpace(home) != "" {
		add(filepath.Join(home, ".ssh", "authorized_keys"))
	}
	if sudoUser != "" && sudoUser != "root" && lookupHome != nil {
		if sudoHome := strings.TrimSpace(lookupHome(sudoUser)); sudoHome != "" {
			add(filepath.Join(sudoHome, ".ssh", "authorized_keys"))
		}
	}
	if lookupHome != nil {
		if vigilHome := strings.TrimSpace(lookupHome("vigil")); vigilHome != "" {
			add(filepath.Join(vigilHome, ".ssh", "authorized_keys"))
		}
	}
	add("/root/.ssh/authorized_keys")
	return paths
}

func parseSSHAuthorizedKeysFiles(paths []string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fp, ok := parseSSHPublicKeyFingerprint(line)
			if !ok {
				continue
			}
			if _, dup := seen[fp]; dup {
				continue
			}
			seen[fp] = struct{}{}
			out = append(out, fp)
		}
	}
	return out
}

// parseSSHPublicKeyFingerprint parses an OpenSSH authorized_keys line and
// returns its SHA256 fingerprint in OpenSSH format ("SHA256:<base64>").
func parseSSHPublicKeyFingerprint(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	fields := splitRespectingQuotes(line)
	for i := 0; i < len(fields)-1; i++ {
		tok := fields[i]
		if !isSSHKeyType(tok) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil || len(raw) < 8 {
			return "", false
		}
		sum := sha256.Sum256(raw)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]), true
	}
	return "", false
}

func isSSHKeyType(s string) bool {
	switch s {
	case "ssh-ed25519", "ssh-rsa", "ssh-dss",
		"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
		return true
	default:
		return false
	}
}

func splitRespectingQuotes(s string) []string {
	var fields []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && inQuote:
			cur.WriteRune(r)
			escaped = true
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}

func mergeUnique(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range append(append([]string(nil), base...), extra...) {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func mergeChatID(ids []int64, id int64) []int64 {
	for _, existing := range ids {
		if existing == id {
			return ids
		}
	}
	return append(ids, id)
}

func isStdinTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		os.Stdin.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&termios)),
	)
	return errno == 0
}

// shouldRunInteractive returns true only when stdin is a TTY, --non-interactive
// was not passed, and the invocation is not already driven by explicit setup flags.
func shouldRunInteractive(stdinTTY, nonInteractive bool, visited map[string]bool) bool {
	if !stdinTTY || nonInteractive {
		return false
	}
	if visited["join"] || visited["hub"] {
		return false
	}
	anyDBFlag := visited["db-driver"] || visited["db-path"] ||
		visited["db-url"] || visited["db-host"] || visited["db-port"] ||
		visited["db-user"] || visited["db-pass"] || visited["db-name"] || visited["db-sslmode"]
	if visited["role"] && (anyDBFlag || visited["hub-listen"] || visited["hub-url"] || visited["provider"] || visited["api-key"] || visited["tg-token"]) {
		return false
	}
	return true
}

func promptDefault(r *bufio.Reader, label, def string) string {
	if def != "" {
		fmt.Printf("  %s [%s]: ", label, def)
	} else {
		fmt.Printf("  %s: ", label)
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return def
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def
	}
	return line
}

// promptSecret reads a secret without echoing keystrokes when attached to a TTY
// by toggling `stty -echo` on /dev/tty and restoring `stty echo` on both normal
// return and SIGINT/SIGTERM interruption.
// In non-TTY pipes or when /dev/tty is unavailable, it falls back to reading r cleanly.
func promptSecret(r *bufio.Reader, out io.Writer, label string, hasExisting bool) string {
	if out == nil {
		out = os.Stdout
	}
	if hasExisting {
		fmt.Fprintf(out, "  %s [*** (enter to keep)]: ", label)
	} else {
		fmt.Fprintf(out, "  %s: ", label)
	}

	restore, noEcho := disableTTYEcho()
	if restore != nil {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		done := make(chan struct{})
		go func() {
			select {
			case sig := <-sigCh:
				restore()
				fmt.Fprintln(out)
				signal.Reset(syscall.SIGINT, syscall.SIGTERM)
				if proc, pErr := os.FindProcess(os.Getpid()); pErr == nil {
					_ = proc.Signal(sig)
				}
			case <-done:
			}
		}()
		defer func() {
			signal.Stop(sigCh)
			close(done)
			restore()
		}()
	}

	line, err := r.ReadString('\n')
	if noEcho {
		fmt.Fprintln(out)
	}
	if err != nil && line == "" {
		return ""
	}
	return strings.TrimSpace(line)
}

func disableTTYEcho() (restore func(), disabled bool) {
	if !isStdinTTY() {
		return nil, false
	}
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return nil, false
	}
	off := exec.Command("stty", "-echo")
	off.Stdin = tty
	if err := off.Run(); err != nil {
		_ = tty.Close()
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			on := exec.Command("stty", "echo")
			on.Stdin = tty
			_ = on.Run()
			_ = tty.Close()
		})
	}, true
}

func nonEmpty(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

func nonZeroPort(port, fallback int) int {
	if port > 0 {
		return port
	}
	return fallback
}

// Keep strconv/config references clean for future expansion.
var (
	_ = strconv.FormatInt
	_ = config.DefaultConfig
)
