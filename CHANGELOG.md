# Changelog

All notable changes to **vigil** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
