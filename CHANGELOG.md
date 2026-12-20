# Changelog

All notable changes to **vigil** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-20

### Added

- PostgreSQL 16 persistence backend (`pgx/v5`) with pooled connections, idempotent schema migrations, and a database-level append-only trigger (`trg_event_chain_append_only`) blocking `UPDATE`/`DELETE` on `event_chain`.
- Linux `fanotify` canary and `/etc/vigil` tamper watcher with kernel PID attribution and automatic fallback to `inotify` when unprivileged.
- Multi-stage static `Dockerfile` (`golang:1.26-alpine` to `alpine:3.21`, non-root `vigil` user, built-in `/api/health` healthcheck).
- GitHub Actions CI (`gofmt`, `go vet`, PostgreSQL 16 race-enabled test suite, static `linux/amd64` + `linux/arm64` builds, `install.sh` syntax check, zero external URL check for embedded UI) and tagged release automation.
- Full documentation suite under `docs/`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.env.example`, and monochrome Geist-style `assets/logo.svg`.

### Changed

- Unified persistent storage exclusively on PostgreSQL 16 for `solo` and `hub` roles while keeping `node` sensors stateless and database-free.
- Expanded runtime configuration overrides and hardened `docker-compose.yml` PostgreSQL healthchecks.

### Security

- Strengthened secret redaction, fail-closed Telegram chat ID enforcement, and strict dual-pass JSON isolation between untrusted evidence and tool-calling triage.

## [0.1.0] - 2026-12-19

### Added

- Initial static pure-Go (`CGO_ENABLED=0`) release supporting `solo`, `hub`, and `node` deployment roles.
- Four-layer defense architecture: perimeter integration (UFW/nftables + CrowdSec), outbound-only `vigil-node` sensor with Ed25519 hash-chained events, central `vigil-hub` witness daemon, and out-of-band cloud kill-switch (Hetzner, Proxmox, Webhook).
- Deterministic 0-token collectors for survival/PSI, listening port exposure, systemd/Docker service health, intrusion/persistence, DDoS/log integrity, and OSV.dev + CISA KEV vulnerability correlation (including Go `debug/buildinfo`).
- Dual-pass AI triage and threat-hunting engine tuned for OpenRouter/DeepSeek with daily USD budget cap, prompt caching metrics, and Tier-0 deterministic fallback.
- Anti-lockout `PolicyGuard`, owner SSH key fingerprint whitelist, reversible action journal, and Dead-Man's Switch auto-rollback.
- 15 typed read-only tools and 8 guarded action tools (intentionally no arbitrary shell tool).
- Embedded Vercel/Geist monochrome web dashboard with REST API and SSE live stream.
- Interactive Telegram bot with inline incident actions, quiet hours with critical piercing, and one-time node enrollment (`/addnode`).
