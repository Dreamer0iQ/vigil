# Changelog

All notable changes to **vigil** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1] - 2026-12-26

### Added

- Self-update CLI subcommand `vigil upd` (`vigil update`) for Linux (`solo`/`hub`/`node`), macOS, and Windows with `--check`, `--version`, `--expected-sha256`, `--require-signature`, `--force`, `--no-restart`, and `--auto-restart`: verifies HTTPS downloads via SHA-256 + Cosign / `gh attestation verify` (warning clearly if neither CLI tool is installed unless `--require-signature` is passed), performs atomic swap with self-check rollback, and prints `vigil nodes re-pin <node> --sha256 <hex>` before restarting `node` daemons.
- Passive GitHub release update notifications (no auto-install; opt out via `VIGIL_NO_UPDATE_CHECK=1`, suppressed on `dev` builds): daemon `/api/overview` `version`/`latest_version`/`update_available` fields, one-time-per-version EN/RU Telegram notices, Sentinel TUI header pill, and plain-text `vigil status` hints.

### Changed

- **IPv6 single-address and `/64` containment (`ddos_logs`, `PolicyGuard`, `firewall_action`, `crowdsec_ban`)**: retain concrete `RawData["ip"]` for single-IPv6 attacks while aggregating rotating multi-source `/64` attacks as canonical `/64` CIDRs with `source_ip`/`source_ips` metadata; added CIDR-aware `NormalizeBlockTarget` and `PolicyGuard.IsOwnerIP` protections, automatic fallback to concrete `source_ip` when a `/64` contains an owner IP, dedicated `nft` `blocked_v6_cidr` interval set, and `cscli decisions ... --range`.
- **L7 HTTP flood timestamp windowing (`ddos_logs.go`)**: bucket CLF and Caddy JSON `"ts"` timestamps per second and evaluate an $O(N)$ 10-second sliding peak window instead of compressing 15s poll batches into 10s; untimestamped batches scale thresholds by elapsed poll interval.
- **Survival `listen_drops` separation (`survival.go`, `pipeline.go`)**: track `TcpExt.SyncookiesSent` deltas and emit `survival:<node>:listen_drops` (`SeverityWarn`/`SeverityHigh`, `VerdictMisconfig`, `ActionNone`, `somaxconn`/backlog guidance) when `ListenDrops >= 100` occurs without high `SYN_RECV` or SYN-cookie activation.
- **`CronCollector` hardening (`cron.go`)**: inspect periodic scripts up to 256 KiB (`cronMaxFileBytes`), reserve `100` slots for systemd timers (`cronTimerMinReserve`), flag suspicious crontab environment overrides (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `ZDOTDIR`, `PYTHONPATH`, `NODE_OPTIONS`, `PERL5OPT`, `PERL5LIB`, `RUBYOPT`, non-standard `SHELL`, unsafe `PATH`) as `@env` entries, and inspect `ExecStartPre`/`ExecStartPost`/`ExecCondition`/`ExecReload` on systemd units.
- **TUI inline Markdown parser (`tui/markdown.go`)**: replaced $O(N^2)$ rescans on unclosed markers (`*`, `` ` ``, `[`, `(`) with an $O(N)$ pre-pass index + binary search and bounded nesting depth (`32`).
- **Node-scoped runtime inspection & Web/TUI action contracts**: honor `node_id` in `GET /api/ports`, `GET /api/services`, `POST /api/scan`, and `POST /api/vulns/scan` via Hub-routed read-only `"scan"` / `"vuln_scan"` commands; expose server-authoritative `can_undo`/`can_confirm` on `/api/audit` (`409 Conflict` when non-undoable) and `undo_expires_at` in `/api/graph/{id}`, aligned across `AuditView`, `GraphView`, and TUI `activeUndoCandidates` (blocking `confirmed`, expired, and non-reversible types such as `patch_package`, `clean_cache`, `kill_process`, `vuln_quarantine`, and `node_repin`).

### Fixed

- Cross-platform `darwin/arm64` build and `go test ./internal/web`: extracted Linux-only `ppoll`/`inotify`/`st.Ctim` code from `intrusion.go` and Linux `openat2`/stat helpers in `internal/tools` behind OS build tags.
- **H#2 (`ddos_logs.go`)**: replaced greedy `.+` in `reSSHFailedPublicKeySSH2` with non-greedy multi-word invalid-user patterns, `ssh2:` count guard, and `<900`-byte length checks against `MSGBUFSIZ=1024` certificate-ID log truncation spoofing; tightened `reSSHFailedPublicKeyCertSSH2` and trailing-peer checks to block self-signed SSH certificate `invalid user` log injection even on short log lines.
- **Benign-noise auto-dismiss & LLM loop (`pipeline.go`, `app.go`)**: always shield `SeverityHigh`, `persistence:*`, `log_integrity:*`, `cron_suspicious:*`, `ssh_non_owner_login:*`, `binary_sha256:*`, `node_identity_tampered:*`, `env_leak:*`, `open_proxy:*`, `unauth_*`, and `suid:*` from silent `benign_noise` dismissal; removed `ClearFingerprint` from `Ignored`/`Muted` auto-dismiss paths and added bounded 6h suppression cooldown (re-opening on severity escalation).
- **`/api/incidents/{id}/analyze` concurrency/rate limits & CAS race (`web`, `store`, `app`)**: enforced global concurrency cap (`2`) + token-bucket rate limit (`10/min`, burst `4`, `429` + `Retry-After`) and introduced `core.IncidentTriageCASStore` (`SaveTriageResultIfOpen` for `'open'` only; `SaveResolvingSummary` for `'resolving'` only) so late triage results never overwrite in-flight resolutions or emit stale `incident_updated` events.
- **Web UI completeness & UX fixes**: added **Cron** tab (`#cron` / `GET /api/cron`), **Analyze (LLM)** actions in `IncidentsView` (`POST /api/incidents/{id}/analyze`), **Unquarantine node** (`POST /api/nodes/{id}/unquarantine`) and **Cloud Binding** modal (`PUT /api/nodes/{id}/cloud`) in `NodesView`, and solo-mode hiding of `Re-pin binary hash`; disabled empty-service Vulns Quarantine with aligned modal copy; added `Clear saved key` checkboxes and save-error key retention in `ProvidersView`; added unauthenticated `GET /api/session` boot probing to eliminate login `429` lockouts; replaced infinite skeletons with error/`Retry` alerts across views; refreshed open incident drawers and live Dead-Man countdowns on SSE; preserved `GraphView` pan/zoom during SSE updates and cleared inspected selection on node switches.
- **Sentinel TUI fixes**: isolated Overview's open/resolving incident list from Incidents tab filters (`[f]` / `[n]`), preserved unsent `Ask` prompts while busy and reset `Ask` state across Hub switches, skipped invalid `PairOptions.Name` derivation from `known_hosts` IPv6/custom-port entries, guarded empty-service Vulns quarantine, cleared `CanResolve` after Cleanup execution (`95s` timeouts across Cleanup/Hunt/Resolve), and added automatic exponential-backoff SSE reconnection.

### Security

- **Infrastructure anti-lockout (`policy`, `app`)**: registered Hub public IPs, enrolled neighbor node IPs, and configured Telegram/LLM/Cloud infra URLs into `PolicyGuard` (`AddProtectedInfraHostURLs`/`AddProtectedInfraIPs`) and ensured static `ownerCIDRs`, Tailscale, WireGuard, loopback, and infra protections cannot be bypassed by `RevokeOwnerIP`.
- **Node-scoped `notme` Telegram callbacks (`telegram`, `app`)**: encode `<nodeID>|<ip>` in `notme` callback data with single-IP validation, `5/10m` per-node rate limits + `10m` dedup, and `OnBanIPOnNode` routing so compromised remote nodes cannot trigger confused-deputy Hub IP bans or `RevokeOwnerIP`.
- **Hub system fingerprint anti-squatting (`app`, `hub`, `store`)**: isolated reserved `heartbeat_timeout:`, `log_tampering:`, `binary_sha256:`, `binary_sha256_changed:`, `node_identity_tampered:`, `mayday:`, and `hub:` prefixes from remote `signed_event` ingestion, and retired/overwrote non-`hub` squatter rows in `saveHubIncidentLocked` and `UpsertSignalIncident`.
- **Remote LLM budget & queue DoS protection (`app`)**: enforced per-node urgent vulnerability LLM quotas (`2/6h`, `15m` spacing with deterministic `$0` fallback), per-node remote triage LLM rate limits (`8/10m`), and per-node `triagePool` queueing cap (`6`).
- **Action mirror validation (`app/routing.go`)**: validated remote `ActionRecord` types (`allowedRemoteActionTypes`), matched tool names, verified `IncidentID` node ownership via `st.GetIncident`, gated/clamped `DeadmanExpiresAt` (`15m`) and `UndoExpiresAt` (`24h`), and bounded JSON snapshot sizes (`16 KiB`).

## [0.2.0] - 2026-12-20

### Added

- `vigil migrate` subcommand executing advisory-locked transactional PostgreSQL 16 migrations (`SET LOCAL statement_timeout='0'`) for least-privilege `vigil_migrator`/`vigil_runtime` upgrades.
- Operator-controlled Layer-4 cloud kill-switch binding via `vigil nodes set-cloud <node-id> --provider <hetzner|proxmox|webhook> --instance <id>` and authenticated `POST`/`PUT /api/nodes/{id}/cloud` (hub ignores node-self-reported cloud IDs to prevent confused-deputy attacks).
- Planned node binary upgrade workflow via `vigil nodes re-pin <node-id> [--sha256 <hex>]` and `POST /api/nodes/{id}/repin`, plus zero-MAYDAY `scripts/install.sh` upgrade checks with automatic rollback.
- Hub Auto-TLS (`hub.auto_tls`) with 10-year Root CA, hot-reloading leaf certificates, and `--tls-fp` / `--hub-url` flags in `vigil setup` and enrollment commands (`/addnode`, Web UI).
- Full English and Russian (`en` / `ru`) Telegram bot localization (`telegram.lang`, `--tg-lang`, `VIGIL_LANG`), covering commands, alerts, inline buttons, and callback toasts.
- Keyless local LLM presets (`ollama`, `vllm`, `lmstudio`, `local`, and loopback `custom` endpoints) across `vigil setup`, `vigil hunt`, `vigil doctor`, `internal/llm`, and the Web UI.
- Authenticated Prometheus `/metrics` endpoint (`web.metrics_public` opt-in for private scrape networks) with per-node status, vulnerability, incident, and daily LLM spend gauges.
- Role-aware `vigil healthcheck` and distroless nonroot container image (`gcr.io/distroless/static-debian12:nonroot`) with multi-arch Trivy scan-what-you-ship, CycloneDX SBOM, and SLSA build provenance.

### Changed

- True lazy JS and CSS code splitting for `@xyflow/react` in the embedded Web UI (zero `.react-flow` rules in eager `app.css`), WCAG 2.1 AA contrast & keyboard/form accessibility improvements (`<form onSubmit>`, `.vigil-flow-card:focus-visible`, `role="alert"` dismissible error toasts).
- SQL-level critical incident counting (`CountOpenCriticalIncidents`) in `/api/overview`, node-scoped `/api/graph/{id}` queries, and bounded concurrent SSE client connections (`429 Too Many Requests` when saturated).
- PostgreSQL `event_chain` immutability extended with `trg_event_chain_no_truncate` (`BEFORE TRUNCATE`) alongside `trg_event_chain_append_only`.
- Safe semver container tagging (`flavor: latest=auto`) so pre-release tags (`v0.2.0-rc1`) never overwrite `:latest`.

## [0.1.0] - 2026-12-20

Initial public release of **vigil**.

### Added

- Static pure-Go (`CGO_ENABLED=0`) daemon supporting `solo`, `hub`, and `node` deployment roles.
- Four-layer defense architecture: perimeter integration (`UFW`/`nftables` + CrowdSec), outbound-only `vigil-node` sensor with Ed25519 hash-chained events, central `vigil-hub` witness daemon, and out-of-band cloud kill-switch (Hetzner, Proxmox, Webhook).
- PostgreSQL 16 persistence backend (`pgx/v5`) with pooled connections, idempotent schema migrations, and a database-level append-only trigger (`trg_event_chain_append_only`) blocking `UPDATE`/`DELETE` on `event_chain` (`node` sensors stay stateless and database-free).
- Linux `fanotify` canary and `/etc/vigil` tamper watcher with kernel PID attribution and automatic `inotify` fallback.
- Deterministic 0-token collectors for survival/PSI, listening port and forgotten proxy exposure, systemd/Docker health, intrusion/persistence, DDoS/log integrity, and OSV.dev + CISA KEV vulnerability correlation (including Go `debug/buildinfo`).
- Dual-pass AI triage and threat-hunting engine tuned for OpenRouter/DeepSeek (`deepseek-v4.1-flash-1214`) with daily USD budget cap, prompt caching metrics, and deterministic Tier-0 fallback.
- Anti-lockout `PolicyGuard`, owner SSH key fingerprint whitelist, reversible 24h action journal, and Dead-Man's Switch auto-rollback.
- 15 typed read-only tools and 8 guarded action tools (intentionally zero arbitrary shell execution).
- Self-contained **Mantine + Phosphor Icons** Web UI (Vercel/Geist monochrome theme, embedded in `internal/web/static/`, zero external CDN/font requests) featuring an interactive **Hub → Child Node Defense Graph** (`GET /api/graph`, `GET /api/graph/{id}`) with per-service `last_monitored_at` timestamps and mitigation history.
- Interactive fail-closed Telegram bot with inline incident actions, quiet hours with critical piercing, and one-time node enrollment (`/addnode`).
- Sentinel Radar branding (`assets/logo.svg`) and selective defense labyrinth animation (`docs/assets/defense-maze.gif`).
- Multi-stage static `Dockerfile` (`golang:1.26-alpine` → `gcr.io/distroless/static-debian12:nonroot`, built-in `vigil healthcheck`).
- GitHub Actions CI (`gofmt`, `go vet`, PostgreSQL 16 race tests + coverage, zero-SQLite guard, `web/` build & bundle sync check, Trivy FS & container image gates, `govulncheck`, `gosec`, static `linux/amd64` + `linux/arm64` cross-builds), Dependabot configuration, and tagged Release workflow publishing archives, `checksums.txt`, CycloneDX SBOM, and provenance attestation.

### Security

- Strict dual-pass JSON isolation between untrusted evidence and tool-calling triage.
- Automatic secret redaction for API keys, JWTs, bearer tokens, PEM blocks, and DSN passwords.
- Fail-closed Telegram `allowed_chat_ids` enforcement and ephemeral Web UI tokens when `VIGIL_WEB_TOKEN` is unset.
