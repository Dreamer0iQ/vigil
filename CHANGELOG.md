# Changelog

All notable changes to **vigil** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
