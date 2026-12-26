<div align="center">
  <img src="assets/logo.svg" width="88" height="88" alt="vigil" />
  <h1>vigil</h1>
  <p><strong>Autonomous Linux survival, intrusion witness, and SecOps daemon in a single static Go binary.</strong></p>

  <p>
    <a href="https://github.com/Dreamer0iQ/vigil/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Dreamer0iQ/vigil/ci.yml?style=flat-square&label=CI&color=111111&labelColor=000000" alt="CI" /></a>
    <a href="https://github.com/Dreamer0iQ/vigil/releases"><img src="https://img.shields.io/github/v/release/Dreamer0iQ/vigil?style=flat-square&label=Release&color=111111&labelColor=000000" alt="Release" /></a>
    <img src="https://img.shields.io/badge/Go-1.26-111111?style=flat-square&labelColor=000000" alt="Go 1.26" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-111111?style=flat-square&labelColor=000000" alt="License: MIT" /></a>
  </p>
</div>

<p align="center">
  Single static pure-Go binary (<code>CGO_ENABLED=0</code>, <code>amd64</code>/<code>arm64</code>) running in <code>solo</code>, <code>hub</code>, or stateless <code>node</code> mode.<br />
  Routine monitoring runs deterministically at <strong>$0 / 0 tokens</strong>; an optional OpenAI-compatible LLM handles triage and threat hunts.
</p>

<div align="center">
  <img src="docs/assets/defense-maze.gif" alt="vigil Sentinel Radar 6-sector defense shield" width="900" />
</div>

## Quick Start

- **`solo` (1 VPS)** defaults to pure-Go **SQLite (`modernc.org/sqlite`, WAL mode, `CGO_ENABLED=0`)** — zero Docker or PostgreSQL required (opt in to PostgreSQL 16 with `--db-driver postgres`).
- **`hub` (fleet)** defaults to **PostgreSQL 16** (or `--db-driver sqlite` for small homelabs `<= ~10` nodes). Remote **`node`** sensors are completely stateless and hold zero DB, LLM, or Telegram secrets.
- Secrets can live in `/etc/vigil/vigil.env` (`0600`, loaded automatically via systemd `EnvironmentFile=-/etc/vigil/vigil.env`).

```sh
# 1. Single VPS (solo — SQLite WAL default, SHA-256 + Cosign verified binary + systemd setup)
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh
# Hardening: pass --require-signature (fail closed unless cosign or gh attestation verifies)
#            or pin VIGIL_EXPECTED_SHA256=<64-hex> (--expected-sha256 <64-hex>) independent of checksums.txt
# Reconfigure anytime: sudo vigil setup  (pass --db-driver postgres for PostgreSQL 16)

# 2. Print Web UI access token & SSH tunnel command (127.0.0.1:9090)
sudo vigil token
```

**Hub + Remote Nodes:** run PostgreSQL 16 natively or via `docker compose up -d postgres` (set `POSTGRES_PASSWORD` in `.env` first — Compose fails fast if unset; or start the **Hub-only** distroless control plane + Postgres stack with `docker compose --profile app up -d`; `solo` and `node` require native Linux systemd install). Mint a one-time token on the hub (`/addnode prod-eu-1` in Telegram or **Nodes → Add Node** in the Web UI), then enroll each node (outbound-only TLS/WS, no inbound ports):

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --join wss://hub.example.com:8443 --token <one-time-token> \
  --node-name prod-eu-1 --hub-fp <hub-ed25519-fp> --tls-fp <hub-ca-tls-fp>
```

## What It Protects

| Sector | Capabilities |
| :--- | :--- |
| **Perimeter & Ports** | `UFW`/`nftables` + CrowdSec integration, `auto_ban_ssh_brute` for confirmed SSH brute-force, L7 HTTP-flood (per-IP & distributed) & L4 TCP SYN-flood (`SYN_RECV` / `ListenDrops`) detection, exposed TCP/UDP socket audit, `.env` leak detection, and open-proxy/SSRF probes |
| **Intrusion & Canary** | Linux `fanotify` kernel PID traps on canary paths, `/etc/vigil`, and `/etc/vigil/vigil.env` (`inotify` fallback), persistence & cron/systemd timer audits (suspicious command flagging + secret redaction), and auth log gap detection |
| **OSV & KEV Vulns** | Live `dpkg`/`apk`/`rpm` (with running-kernel `uname -r` ABI matching) and Go `debug/buildinfo` scanning against OSV.dev + CISA KEV, correlated with exposed ports, plus targeted `patch_package` |
| **Survival & Disk** | Zero-token Linux PSI (CPU/mem/IO), OOM/disk/inode monitoring, and allowlisted `/clean` Smart Cleanup for caches & stale `/tmp` |
| **AI Triage & Policy** | Dual-pass sanitizer + triage across any OpenAI-compatible LLM (DeepSeek, OpenRouter, OpenCode, Ollama/vLLM), daily USD cap, anti-lockout `PolicyGuard`, 24h Undo, Dead-Man's Switch, and **26 typed tools** (16 read-only + 10 action, zero shell exec) |
| **Signed Hub Chain** | Outbound-only WebSocket sensors, Ed25519 hash-chained append-only `event_chain` (PostgreSQL 16 or SQLite WAL, verifiable via `vigil chain verify`), and out-of-band Cloud Kill-Switch (Hetzner, Proxmox, Webhook) |

## Control Plane

- **Web UI (`127.0.0.1:9090`)** — Embedded zero-CDN React/Mantine dashboard with SSE live stream, Hub → Node Defense Graph, incident traces, vulnerability matrix, and Prometheus `/metrics`.
- **Telegram Bot (`en` / `ru`, fail-closed)** — In-place incident approvals and slash commands: `/status`, `/scan`, `/hunt`, `/clean`, `/vulns`, `/addnode`, `/undo`, `/stop` (pause), `/resume`, and `/ask`.
- **Control Plane Updates (`vigil upd`)** — Self-update CLI (`vigil upd --check` / `sudo vigil upd` on Linux or `vigil upd` on macOS/Windows) verifying SHA-256 and Cosign / GitHub attestations (pass `--require-signature` to fail closed if neither is installed), plus passive release update notifications in TUI/CLI/Telegram (`/api/overview`; opt out via `VIGIL_NO_UPDATE_CHECK=1`).
- **CLI & Sentinel TUI** — Local Linux daemon commands (`vigil setup`, `vigil doctor`, `vigil status`, `vigil scan`, `vigil hunt`, `vigil vulns`, `vigil cron`, `vigil undo`, `vigil upd`, `vigil migrate`, `vigil nodes re-pin --all --sha256 <hex>`, `vigil chain verify <node-id>`, `vigil archive-chain <node-id> --through-seq <N> --out <file>`, `vigil token`) plus a cross-platform SSH key-only Sentinel TUI (`[1] Overview` through `[6] Cron` for cron jobs & systemd timers with suspicious-command flagging and secret redaction, `Actionable` default incident filter, blended priority badges, on-demand `[g] Analyze`, and rendered Markdown + tables in `Ask` & incident dossiers).

## Laptop Control (SSH Key-Only TUI & CLI)

Manage remote Linux Hubs from macOS (`arm64`/`amd64`), Linux, or Windows (`amd64`) using **SSH public-key auth only** (`ssh-agent` / `~/.ssh/config`, host-key pinning, zero passwords, zero local port forwarding):

```sh
# macOS client (SHA-256 verified, no sudo/systemd)
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh

# Linux laptop client-only (skips local daemon & systemd setup)
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- --skip-setup

vigil connect                     # pair Hub from ~/.ssh/config or pass ops@prod-hub
vigil                             # launch Sentinel TUI (`vigil ui` / `tui` / `dash`, tabs [1]–[6] Cron)
vigil status                      # fleet health, alerts, and AI spend (--json, -H <hub>)
vigil cron --suspicious           # audit fleet cron jobs & systemd timers (flagged & secret-redacted)
vigil clean                       # Smart Disk & Cache Hygiene analysis & confirmation
vigil ask "why did disk spike?"   # read-only AI check on your Hub or node
vigil upd                         # self-update CLI/daemon (`--check`, `--require-signature`)
```

<details>
<summary>Screenshots</summary>
<br />

| Overview & telemetry | Incident drawer & agent trace |
| :---: | :---: |
| ![Overview](docs/screenshots/overview.png) | ![Incidents](docs/screenshots/incidents.png) |

| Defense Graph (Hub) | Defense Graph (Node drill-down) |
| :---: | :---: |
| ![Hub graph](docs/screenshots/graph-hub.png) | ![Node graph](docs/screenshots/graph-node.png) |

| Vulnerabilities (OSV + KEV) | Nodes & Cloud Kill-Switch |
| :---: | :---: |
| ![Vulnerabilities](docs/screenshots/vulns.png) | ![Nodes](docs/screenshots/nodes.png) |

</details>

## Docs

- [docs/architecture.md](docs/architecture.md) — 4-layer defense model, Ed25519 pinning, `event_chain`, typed tools, and Cloud Kill-Switch
- [docs/deployment.md](docs/deployment.md) — SQLite WAL & PostgreSQL 16, `vigil.env`, `event_chain` verify/archive, Hub-only Docker, reverse proxies, Tailscale, systemd
- [docs/providers-and-budget.md](docs/providers-and-budget.md) — LLM presets (DeepSeek, OpenRouter, OpenCode, Ollama/vLLM, custom), prompt caching, budget caps
- [docs/README.md](docs/README.md) — Documentation index, resource footprint, and troubleshooting FAQ

---

<p align="center">
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="LICENSE">MIT License</a>
</p>
