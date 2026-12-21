<div align="center">
  <img src="assets/logo.svg" width="96" height="96" alt="vigil" />
  <h1>vigil</h1>
  <p><strong>Autonomous Linux survival, intrusion witness, and SecOps daemon in a single static Go binary.</strong></p>

  <p>
    <a href="https://github.com/Dreamer0iQ/vigil/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Dreamer0iQ/vigil/ci.yml?style=flat-square&label=CI&color=111111&labelColor=000000" alt="CI" /></a>
    <a href="https://github.com/Dreamer0iQ/vigil/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/Security-Trivy%20%7C%20govulncheck-111111?style=flat-square&labelColor=000000" alt="Security: Trivy | govulncheck" /></a>
    <a href="https://github.com/Dreamer0iQ/vigil/releases"><img src="https://img.shields.io/github/v/release/Dreamer0iQ/vigil?style=flat-square&label=Release&color=111111&labelColor=000000" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-111111?style=flat-square&labelColor=000000" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Go-1.26-111111?style=flat-square&labelColor=000000" alt="Go 1.26" />
    <img src="https://img.shields.io/badge/PostgreSQL-16-111111?style=flat-square&labelColor=000000" alt="PostgreSQL 16" />
    <img src="https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-111111?style=flat-square&labelColor=000000" alt="Arch: amd64 | arm64" />
  </p>
</div>

**vigil** implements a four-layer defense model — perimeter integration, outbound-only `node` sensors, a tamper-evident `hub` witness, and an out-of-band cloud kill-switch — shipped as a single static pure-Go binary (`CGO_ENABLED=0`) that runs in `solo`, `hub`, or `node` mode.

All routine monitoring executes deterministically at zero token cost; an optional dual-pass AI engine handles incident triage, threat hunts, and read-only operator Q&A.

<div align="center">
  <img src="docs/assets/defense-maze.gif" alt="vigil selective defense maze" width="900" />
</div>

<details>
<summary>Screenshots</summary>
<br />

| Overview & survival telemetry | Incident drawer & agent trace |
| :---: | :---: |
| ![Overview dashboard](docs/screenshots/overview.png) | ![Incident drawer and agent steps](docs/screenshots/incidents.png) |

| Defense Graph (Hub topology) | Defense Graph (Child node drill-down) |
| :---: | :---: |
| ![Defense Graph hub topology](docs/screenshots/graph-hub.png) | ![Defense Graph child node drill-down](docs/screenshots/graph-node.png) |

| Vulnerabilities (OSV.dev + CISA KEV) | Nodes & Cloud Kill-Switch |
| :---: | :---: |
| ![Vulnerabilities table](docs/screenshots/vulns.png) | ![Witness nodes and security rules](docs/screenshots/nodes.png) |

</details>

## Features

- **4-Layer Defense** — Pairs host perimeter tooling (`UFW`/`nftables` + CrowdSec) with outbound Ed25519 sensors, a separate witness hub, and out-of-band cloud containment.
- **AI Agent-Loop (DeepSeek V4.1 Flash 1214)** — Dual-pass prompt-injection isolation (`Pass 1` strictly tool-free sanitizer → `Pass 2` typed JSON triage) with prefix caching, daily USD budget cap, and deterministic Tier-0 fallback.
- **Server Survival & PSI** — Zero-token polling of Linux Pressure Stall Information (CPU/memory/IO), load average, CPU steal, memory trends, disk usage, and inode exhaustion.
- **Intrusion & `fanotify` Canaries** — Watches configured canary paths and `/etc/vigil` with Linux `fanotify` kernel PID attribution (graceful `inotify` fallback), persistence checks, and auth log gap detection.
- **OSV.dev + CISA KEV Vulnerabilities** — Audits `dpkg`/`apk` packages and Go ELF binaries via `debug/buildinfo` (no binary execution), correlating findings directly against exposed listening sockets.
- **Anti-Lockout & SSH Key Whitelist** — `PolicyGuard` protects loopback, active SSH client IPs, Tailscale (`100.64.0.0/10`), WireGuard management links, critical PIDs/services, and owner SSH key fingerprints captured during setup.
- **Witness Hub/Node & Cloud Kill-Switch** — Outbound-only WebSocket sensors sign append-only hash-chained events with Ed25519; hub triggers one-tap Hetzner, Proxmox, or Webhook lock/snapshot/power-off actions.
- **Telegram Bot, Defense Graph & Embedded Web UI** — Fail-closed Telegram bot with in-place incident cards and a 100% self-contained Mantine + Phosphor Icons dashboard (Vercel/Geist monochrome theme) featuring an interactive Hub → Child Node Defense Graph showing monitored services, `last_monitored_at` timestamps, closed mitigations, and open risks over HTTP + SSE.

## Scope & Trade-offs

- **In-OS defense vs full `root` compromise** — No local agent can stop an attacker who already holds `root` on the monitored host. `vigil-node` limits blast radius by carrying zero DB/LLM/Telegram secrets, emitting `mayday` tamper events while able, and forcing missed-heartbeat / key-drift / seq-gap alerts onto a separate witness `hub` with out-of-band Cloud Kill-Switch actions.
- **Direct OSV.dev + CISA KEV API vs heavy scanners** — Querying upstream APIs directly avoids bundling 1.4 GB local vulnerability databases, heavy third-party runtimes, and unnecessary supply-chain surface. Trade-off: vulnerability scans require outbound HTTPS access from the host.
- **PostgreSQL 16 on `solo`/`hub`, stateless `node`** — Persistent state, audit history, and the trigger-protected append-only `event_chain` ledger require PostgreSQL 16 (`pgx/v5`) on `solo` and `hub`. `node` sensors stay completely database-less, LLM-less, and Telegram-token-less.
- **Human-in-the-loop by default vs opt-in auto-freeze** — Disruptive remediation requires explicit operator confirmation via Telegram or Web UI. Opt-in `security.auto_freeze_enabled` (default `false`) targets non-protected processes only and never touches interactive owner SSH sessions (`pts/*` with `sshd` lineage).

## Quick Start

### Option 1 — Single Host (`solo` + PostgreSQL 16)

Start PostgreSQL 16 (no `git clone` required; binds strictly to `127.0.0.1:5432`):

```sh
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
docker run -d --name vigil-postgres --restart unless-stopped \
  -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD="$POSTGRES_PASSWORD" -e POSTGRES_DB=vigil \
  -p 127.0.0.1:5432:5432 -v vigil-pgdata:/var/lib/postgresql/data \
  postgres:16-alpine
```

Install and configure `vigil` in `solo` mode (`install.sh` verifies SHA-256 checksums, backs up and verifies upgrades with automatic rollback, and elevates `vigil setup` via `sudo` so `/etc/vigil/config.yaml` and `/etc/systemd/system/vigil.service` are written cleanly; passing flags automatically skips interactive prompts):

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --role solo \
  --db-url "postgres://vigil:${POSTGRES_PASSWORD}@127.0.0.1:5432/vigil?sslmode=disable" \
  --provider openrouter \
  --api-key "$OPENROUTER_API_KEY" \
  --tg-token "$TELEGRAM_BOT_TOKEN" \
  --tg-chat-id 123456789 \
  --start
```

Open the Web UI securely from your laptop (the dashboard binds to `127.0.0.1:9090` by default):

```sh
sudo vigil token
# Then on your local machine:
ssh -L 9090:127.0.0.1:9090 <user>@<server-ip>
# Open http://127.0.0.1:9090 and paste the access token
```

### Option 2 — Witness Hub + Remote Nodes

On the **hub** host (with PostgreSQL 16 running):

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --role hub \
  --hub-listen 0.0.0.0:8443 \
  --hub-url wss://hub.example.com:8443 \
  --db-url "postgres://vigil:${POSTGRES_PASSWORD}@127.0.0.1:5432/vigil?sslmode=disable" \
  --provider deepseek \
  --api-key "$DEEPSEEK_API_KEY" \
  --tg-token "$TELEGRAM_BOT_TOKEN" \
  --tg-chat-id 123456789 \
  --start
```

> **Transport security:** Hub transport supports out-of-the-box Auto-TLS (`hub.auto_tls: true`, 10-year Root CA + hot-reloading leaf cert verified alongside `hub.pinned_hub_fp`) or explicit certificates (`hub.tls_cert_path` / `hub.tls_key_path`). Plaintext WebSocket is disabled unless `hub.allow_insecure_ws: true` is explicitly opted in (for example, behind a local TLS reverse proxy or Tailscale).

Mint a one-time enrollment token via Telegram (`/addnode prod-eu-1`) or the Web UI (**Nodes → Add Node**), then enroll each **node** (no PostgreSQL, no LLM key, no inbound ports):

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --join wss://hub.example.com:8443 \
  --token <one-time-token> \
  --node-name prod-eu-1 \
  --hub-fp <hub-ed25519-fp> \
  --tls-fp <hub-ca-tls-fp>
```

### Local Development

```sh
git clone https://github.com/Dreamer0iQ/vigil.git
cd vigil
docker compose up -d postgres
make build        # static ./vigil (CGO_ENABLED=0)
make vet          # go vet ./...
VIGIL_TEST_POSTGRES_DSN="postgres://vigil:vigil@127.0.0.1:5432/vigil?sslmode=disable" make test
```

## LLM Provider Configuration

Built-in presets are defined in `internal/config/` (`openrouter`, `deepseek`, `opencode`, `ollama`, `vllm`, `lmstudio`, `local`, `custom`). Any OpenAI-compatible provider works via `preset: custom`.

| Provider | Config Preset | Base URL | Model | Pricing (in / out / cached per 1M) |
| :--- | :--- | :--- | :--- | :--- |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` | `deepseek/deepseek-v4.1-flash-1214` | `$0.15 / $0.60 / $0.003` |
| DeepSeek Direct | `deepseek` | `https://api.deepseek.com/v1` | `deepseek-flash` | `$0.15 / $0.60 / $0.003` |
| OpenCode Zen | `opencode` | `https://opencode.ai/zen/go/v1` | `deepseek-v4.1-flash-fast` | `$0.15 / $0.60 / $0.003` |
| Ollama (Local) | `ollama` | `http://127.0.0.1:11434/v1` | `qwen2.5:7b` | `$0.00 / $0.00 / $0.00` |
| vLLM (Local) | `vllm` | `http://127.0.0.1:8000/v1` | `default` | `$0.00 / $0.00 / $0.00` |
| LM Studio (Local) | `lmstudio` | `http://127.0.0.1:1234/v1` | `local-model` | `$0.00 / $0.00 / $0.00` |
| Local OpenAI | `local` | `http://127.0.0.1:8080/v1` | `local-model` | `$0.00 / $0.00 / $0.00` |
| Custom (Fireworks, DeepInfra, etc.) | `custom` | user-defined OpenAI-compatible URL | user-defined model ID | custom (`$0.00` on loopback) |

Environment overrides: `VIGIL_DATABASE_URL` (fallback `DATABASE_URL`), `VIGIL_API_KEY`, `VIGIL_FALLBACK_API_KEY`, `VIGIL_TG_TOKEN`, `VIGIL_LANG` (`en` default or `ru`), `VIGIL_WEB_TOKEN`, `VIGIL_CLOUD_TOKEN`, `VIGIL_WEBHOOK_SECRET`, `VIGIL_ALERT_WEBHOOK_SECRET`, `VIGIL_JOIN_TOKEN`, `VIGIL_LOG_LEVEL` (`debug`/`info`/`warn`/`error`), `VIGIL_LOG_FORMAT` (`text` default or `json`). See [docs/providers-and-budget.md](docs/providers-and-budget.md) for Tier 2 escalation, prompt caching, and daily USD budget caps.

## Security & Guardrails

| Component | Implementation |
| :--- | :--- |
| Witness Identity | Ed25519 challenge-response, one-time join token, pinned hub fingerprint (`hub.pinned_hub_fp`), planned-upgrade binary re-pinning (`vigil nodes re-pin`) |
| Transport TLS | Hub Auto-TLS (`hub.auto_tls`, pre-pinned via `--tls-fp`) or custom certs (`hub.tls_cert_path`/`tls_key_path`); native Web UI HTTPS (`web.tls_cert_path`/`tls_key_path`) |
| Tamper-Evident Ledger | Append-only `event_chain` table protected by PostgreSQL trigger `trg_event_chain_append_only` |
| Canary Watcher | Linux `fanotify` with kernel PID attribution on canary paths and `/etc/vigil` (`inotify` fallback) |
| Tool Sandboxing | 15 typed read-only tools + 8 guarded action tools; intentionally zero arbitrary shell execution |
| Prompt-Injection Guard | Pass 1 strictly tool-free sanitizer (`<untrusted_evidence>`) → Pass 2 typed `SanitizedEvidence` JSON |
| Secret Redaction | Automatic masking of keys, JWTs, bearer tokens, PEM blocks, and DSN passwords (`[REDACTED:<class>:<hash8>]`) |
| Anti-Lockout | `PolicyGuard` protects loopback, active SSH IPs, Tailscale `100.64.0.0/10`, critical units, and owner SSH keys |
| Rollback Safety | `0600` rollback snapshots, 24h Undo journal, and Dead-Man's Switch auto-revert (`deadman_minutes`) |
| Control Plane Auth | Fail-closed Telegram `allowed_chat_ids` (`telegram.lang`: `en`/`ru`); ephemeral random Web UI token when `VIGIL_WEB_TOKEN` is unset; bounded per-IP login and `/api/*` auth rate limiting (`429` + `Retry-After`) |

Full threat model and private disclosure instructions: [SECURITY.md](SECURITY.md).

## CLI & Telegram

```sh
vigil setup                      # Interactive (no-echo secrets) or flag-driven (--non-interactive) setup + systemd unit
vigil migrate                    # Run PostgreSQL schema migrations under advisory lock and exit 0 (least-privilege upgrades)
vigil doctor                     # Verify fanotify/inotify, PSI, config perms, DB, and integrations (non-zero exit on failure)
vigil status [--json]            # Live survival snapshot, ports, services, and daily LLM spend
vigil scan                       # Run immediate deterministic security & survival scan
vigil hunt                       # On-demand AI threat hunt (or deterministic summary)
vigil vulns                      # Inventory packages + Go buildinfo against OSV.dev & CISA KEV
vigil work 30m                   # Open quiet deploy/maintenance window (never mutes critical/tamper)
vigil undo <id>                  # Revert a journaled remediation action
vigil nodes re-pin <id> [--sha256 <hex>]  # Authorize a planned node binary upgrade on the hub
vigil nodes set-cloud <id> --provider <hetzner|proxmox|webhook> --instance <id>  # Bind Layer-4 cloud kill-switch target on the hub
vigil healthcheck                # Role-aware liveness probe (API+DB for solo/hub; daemon+key for node)
```

Telegram commands (fail-closed to `telegram.allowed_chat_ids`; set `telegram.lang: en` (default) or `ru`, or `VIGIL_LANG`):

| Command | Action |
| :--- | :--- |
| `/addnode [name]` | Mint a one-time Ed25519 enrollment token (`hub` role) |
| `/hunt` | Trigger an on-demand AI threat hunt |
| `/vulns` | Summarize exposed and KEV-flagged vulnerabilities |
| `/deploy` / `/work [dur]` | Open a quiet deploy or maintenance window |
| `/ask <question>` | Read-only Q&A against live host state (or send free text) |
| `/stop` | Pause automated actions immediately |
| `/status` / `/scan` / `/ports` / `/services` / `/cost` / `/undo` / `/unban` | Live diagnostics, spend tracking, and remediation controls |

## Architecture

```mermaid
flowchart LR
    P["Layer 1: Perimeter<br/>UFW / nftables · CrowdSec"] --> N["Layer 2: vigil-node<br/>0-Token Collectors · fanotify<br/>Typed Action Runner"]
    N -->|"Outbound TLS/WS<br/>Pinned Ed25519 Hash-Chain"| H["Layer 3: vigil-hub<br/>Witness · PostgreSQL 16<br/>Dual-Pass DeepSeek 1214"]
    H --> UI["Telegram Bot · /metrics<br/>Embedded Web UI (SSE)"]
    H --> K["Layer 4: Cloud Kill-Switch<br/>Hetzner · Proxmox · Webhook"]
```

Repository layout:

- [cmd/vigil/](cmd/vigil/) — CLI entrypoint, commands, interactive setup wizard, and terminal styling
- [internal/app/](internal/app/) — Daemon runtime wiring and lifecycle orchestration
- [internal/agent/](internal/agent/) — Dual-pass prompt-injection-isolated AI triage and hunt engine
- [internal/bus/](internal/bus/) — In-process pub/sub event bus
- [internal/cloud/](internal/cloud/) — Out-of-band kill-switch controllers (Hetzner, Proxmox, Webhook)
- [internal/collector/](internal/collector/) — 0-token survival, exposure, service, intrusion/`fanotify`, DDoS, and OSV/KEV collectors
- [internal/config/](internal/config/) — YAML config loading, provider presets, env overrides, and atomic `0600` persistence
- [internal/core/](internal/core/) — Shared domain types and subsystem interfaces
- [internal/hub/](internal/hub/) — Ed25519 WebSocket witness server, node client, and wire protocol
- [internal/llm/](internal/llm/) — OpenAI-compatible client, caching metrics, Tier 1/Tier 2 router, and daily USD budget cap
- [internal/policy/](internal/policy/) — `PolicyGuard` anti-lockout rules, secret redactor, and undo journal
- [internal/store/](internal/store/) — PostgreSQL 16 (`pgx/v5`) store, migrations, append-only `event_chain` trigger, retention pruning, and memory test store
- [internal/telegram/](internal/telegram/) — Fail-closed Telegram bot client, localized alerts (`en`/`ru`), inline buttons, and commands
- [internal/tools/](internal/tools/) — 15 typed read-only tools and 8 guarded action tools (no shell tool)
- [internal/web/](internal/web/) — REST API, Prometheus `/metrics`, SSE live stream, Defense Graph endpoints, native TLS, and embedded zero-external-URL dashboard bundle (`static/`)
- [web/](web/) — React 19 + TypeScript + Mantine v8 + Phosphor Icons frontend source compiled into `internal/web/static/`
- [scripts/](scripts/) — Cross-arch Linux release installer (`install.sh`) with checksum verification and upgrade rollback
- [docs/](docs/) — Architecture, deployment, provider, and troubleshooting documentation

## Operations

- **Health probe** — `GET /api/health` on the Web UI listener (`127.0.0.1:9090`), and `GET /health` on the Hub WebSocket listener (`:8443`).
- **Prometheus `/metrics`** — `GET /metrics` exposes `text/plain; version=0.0.4` gauges (`vigil_up`, `vigil_db_up`, `vigil_cpu_pct`, `vigil_mem_avail_bytes`, `vigil_disk_pct`, `vigil_incidents_open`, `vigil_vulns_open`, `vigil_vulns_kev`, `vigil_vulns_actionable`, `vigil_nodes_total`, `vigil_nodes_online`, `vigil_nodes_tampered`, `vigil_node_status{node,status}`, `vigil_node_cpu_percent{node}`, `vigil_node_mem_percent{node}`, `vigil_node_disk_percent{node}`, `vigil_llm_spend_usd_today`). Authenticated by bearer/cookie by default; set `web.metrics_public: true` only on private scrape networks.
- **Live event stream** — `GET /api/stream` (Server-Sent Events; disable proxy buffering when fronting with Nginx or Caddy).
- **Database retention** — Automatic periodic pruning keeps PostgreSQL disk usage bounded with configurable windows (`database.retention_metrics_days`: 14, `retention_steps_days`: 30, `retention_usage_days`: 90, `retention_incidents_days`: 90) while preserving the append-only `event_chain` witness ledger.
- **Planned node upgrades** — `install.sh` backs up the existing binary, verifies `vigil version` and `systemctl restart vigil` (automatically rolling back and restarting the previous binary on failure), and auto-skips `vigil setup` when `/etc/vigil/config.yaml` already exists (or when `--skip-setup` is passed). Before restarting an upgraded remote `node`, authorize its new binary on the hub with `vigil nodes re-pin <node-id>` (or **Nodes → Re-pin binary hash** in the Web UI).
- **systemd limits** — Default unit sets `MemoryMax=512M` (`192M` for `node`), `CPUQuota=15%`, `OOMScoreAdjust=-500`, `ProtectSystem=full`, `ReadWritePaths=/var/lib/vigil /etc/vigil -/etc/ufw -/etc/nftables.conf`, `PrivateTmp=false` (so vigil can inspect host `/tmp` and `/var/tmp`).
- **PostgreSQL backups** — Run `pg_dump --format=custom` on a schedule and verify with `pg_restore --list` (see [docs/deployment.md](docs/deployment.md)).
- **Diagnostics** — Run `vigil doctor` after installs, upgrades, or firewall changes to verify permissions, `fanotify`/`inotify`, database connectivity, and integrations.

## Documentation

- [docs/README.md](docs/README.md) — Documentation index, resource footprint table, and troubleshooting FAQ
- [docs/architecture.md](docs/architecture.md) — 4-layer defense model, wire protocol, Ed25519 pinning, `event_chain`, and Cloud Kill-Switch
- [docs/deployment.md](docs/deployment.md) — PostgreSQL 16 retention & backups, Auto-TLS, Web UI TLS, Prometheus `/metrics`, Caddy & Nginx proxies, Tailscale, and systemd
- [docs/providers-and-budget.md](docs/providers-and-budget.md) — LLM presets, custom endpoints, prompt caching, Tier 2 escalation, and daily budget cap

---

<p align="center">
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="CODE_OF_CONDUCT.md">Code of Conduct</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="LICENSE">MIT License</a>
</p>
