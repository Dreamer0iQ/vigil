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

`solo` and `hub` require **PostgreSQL 16** (no SQLite); remote `node` sensors are completely stateless and hold zero DB, LLM, or Telegram secrets.

```sh
# 1. PostgreSQL 16 (solo / hub only — bound to 127.0.0.1)
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run -d --name vigil-postgres --restart unless-stopped \
  -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" -e POSTGRES_DB=vigil \
  -p 127.0.0.1:5432:5432 -v vigil-pgdata:/var/lib/postgresql/data postgres:16-alpine

# 2. Install (SHA-256 verified) & run interactive wizard + systemd setup
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh
# Reconfigure anytime: sudo vigil setup

# 3. Print Web UI access token & SSH tunnel command (127.0.0.1:9090)
sudo vigil token
```

**Hub + Remote Node:** mint a one-time token on the hub (`/addnode prod-eu-1` in Telegram or **Nodes → Add Node** in the Web UI), then enroll each node (outbound-only TLS/WS, no inbound ports):

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --join wss://hub.example.com:8443 --token <one-time-token> \
  --node-name prod-eu-1 --hub-fp <hub-ed25519-fp> --tls-fp <hub-ca-tls-fp>
```

## What It Protects

| Sector | Capabilities |
| :--- | :--- |
| **Perimeter & Ports** | `UFW`/`nftables` + CrowdSec integration, exposed socket audit, `.env` leak detection, and open-proxy/SSRF probes |
| **Intrusion & Canary** | Linux `fanotify` kernel PID traps on canary paths & `/etc/vigil` (`inotify` fallback), persistence checks, and auth log gap detection |
| **OSV & KEV Vulns** | Live `dpkg`/`apk` and Go `debug/buildinfo` scanning against OSV.dev + CISA KEV, correlated with exposed ports, plus targeted `patch_package` |
| **Survival & Disk** | Zero-token Linux PSI (CPU/mem/IO), OOM/disk/inode monitoring, and allowlisted `/clean` Smart Cleanup for caches & stale `/tmp` |
| **AI Triage & Policy** | Dual-pass sanitizer + triage across any OpenAI-compatible LLM (DeepSeek, OpenRouter, OpenCode, Ollama/vLLM), daily USD cap, anti-lockout `PolicyGuard`, 24h Undo, Dead-Man's Switch, and 26 typed tools (zero shell exec) |
| **Signed Hub Chain** | Outbound-only WebSocket sensors, Ed25519 hash-chained append-only PostgreSQL 16 `event_chain`, and out-of-band Cloud Kill-Switch (Hetzner, Proxmox, Webhook) |

## Control Plane

- **Web UI (`127.0.0.1:9090`)** — Embedded zero-CDN React/Mantine dashboard with SSE live stream, Hub → Node Defense Graph, incident traces, vulnerability matrix, and Prometheus `/metrics`.
- **Telegram Bot (`en` / `ru`, fail-closed)** — In-place incident approvals and slash commands: `/status`, `/scan`, `/hunt`, `/clean`, `/vulns`, `/addnode`, `/undo`, `/stop` (pause), `/resume`, and `/ask`.
- **CLI** — `vigil setup`, `vigil doctor`, `vigil status`, `vigil scan`, `vigil hunt`, `vigil vulns`, `vigil undo`, `vigil migrate`, `vigil nodes re-pin`, `vigil token`.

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

- [docs/architecture.md](docs/architecture.md) — 4-layer defense model, Ed25519 pinning, `event_chain`, and Cloud Kill-Switch
- [docs/deployment.md](docs/deployment.md) — PostgreSQL 16 retention & backups, Auto-TLS, Web UI TLS, `/metrics`, reverse proxies, Tailscale, systemd
- [docs/providers-and-budget.md](docs/providers-and-budget.md) — LLM presets (DeepSeek, OpenRouter, OpenCode, Ollama/vLLM, custom), prompt caching, budget caps
- [docs/README.md](docs/README.md) — Documentation index, resource footprint, and troubleshooting FAQ

---

<p align="center">
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="LICENSE">MIT License</a>
</p>
