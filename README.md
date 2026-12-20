# ▲ vigil

Autonomous Linux survival, exposure, vulnerability, and intrusion witness daemon. Single static pure-Go binary (`CGO_ENABLED=0`) with an embedded monochrome dashboard, Telegram operator bot, Ed25519 witness hub, and dual-pass AI triage.

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh
```

---

## Architecture

Four independent defense layers keep monitored hosts observable and recoverable even if one layer is degraded or compromised:

```text
Layer 1  Perimeter        UFW / nftables · CrowdSec integration
Layer 2  vigil-node       Outbound-only sensor · zero LLM keys · Ed25519 hash-chained events · inotify canaries
Layer 3  vigil-hub        Witness server · DeepSeek 1214 dual-pass AI triage · embedded web UI · Telegram bot
Layer 4  Cloud Kill-Switch Out-of-band Firewall Lock · Snapshot · Power Off (Hetzner, Proxmox, Webhook)
```

| Role | Binary Footprint | Database | LLM Key | Inbound Ports | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `solo` | Single binary (`CGO_ENABLED=0`) | PostgreSQL (`pgx/v5`) | Optional | `127.0.0.1:9090` (UI) | All-in-one sentinel for one VPS |
| `hub` | Single binary (`CGO_ENABLED=0`) | PostgreSQL (`pgx/v5`) | Optional | `:8443` (WS), `127.0.0.1:9090` | Central witness, AI brain, Telegram & Web UI |
| `node` | Single binary (stateless ring buffer) | **None** | None | None (outbound dial) | Hardened sensor for production servers |

---

## Quickstart

### 1. Start PostgreSQL (`solo` / `hub` only)

```sh
docker compose up -d postgres
```

> `node` sensors are completely stateless and require **no** PostgreSQL database, no LLM keys, and no inbound ports.

### 2. Solo (single server)

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --role solo \
  --db-url "postgres://vigil:vigil@127.0.0.1:5432/vigil?sslmode=disable" \
  --provider openrouter \
  --api-key "$OPENROUTER_API_KEY" \
  --tg-token "$TELEGRAM_BOT_TOKEN" \
  --tg-chat-id 123456789
```

### 3. Hub (central witness + AI brain)

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --role hub \
  --hub-listen 0.0.0.0:8443 \
  --db-url "postgres://vigil:vigil@127.0.0.1:5432/vigil?sslmode=disable" \
  --provider deepseek \
  --api-key "$DEEPSEEK_API_KEY" \
  --tg-token "$TELEGRAM_BOT_TOKEN"
```

Create a one-time join token from Telegram (`/addnode`) or the Web UI (**Nodes → Add Node**), then enroll each node.

### 4. Node (zero-key outbound sensor)

```sh
vigil setup \
  --join https://hub.example.com:8443 \
  --token <one-time-token> \
  --node-name prod-eu-1 \
  --hub-fp <hub-ed25519-fp>
```

Or via installer pipe:

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- \
  --join https://hub.example.com:8443 \
  --token <one-time-token> \
  --node-name prod-eu-1 \
  --hub-fp <hub-ed25519-fp>
```

> Enable the generated hardened systemd unit (`MemoryMax=128M`, `CPUQuota=15%`, `OOMScoreAdjust=-500`, `ProtectSystem=full`, `PrivateTmp=true`):
> ```sh
> sudo systemctl daemon-reload && sudo systemctl enable --now vigil
> ```

---

## LLM Provider Presets

OpenAI-compatible providers with prompt caching, token accounting, and daily USD budget fallback to deterministic Tier-0 triage:

| Preset | Default Base URL | Default Model | Pricing (in / out / cached per 1M) |
| :--- | :--- | :--- | :--- |
| `openrouter` | `https://openrouter.ai/api/v1` | `deepseek/deepseek-v4.1-flash-1214` | `$0.15 / $0.60 / $0.003` |
| `deepseek` | `https://api.deepseek.com/v1` | `deepseek-flash` | `$0.15 / $0.60 / $0.003` |
| `custom` | `--base-url <url>` | `--model <id>` | custom |

Database flags: `--db-url` (or `--db-host`, `--db-port`, `--db-user`, `--db-pass`, `--db-name`, `--db-sslmode`).

Environment overrides: `VIGIL_DATABASE_URL` (fallback `DATABASE_URL`), `VIGIL_API_KEY`, `VIGIL_TG_TOKEN`, `VIGIL_WEB_TOKEN`, `VIGIL_CLOUD_TOKEN`, `VIGIL_JOIN_TOKEN`.

---

## Telegram Commands & Inline Controls

Access is fail-closed via `telegram.allowed_chat_ids`. Alerts are grouped and updated in place; quiet hours suppress low-severity noise while `critical`, `compromise`, canary, and tamper events always pierce.

| Command | Action |
| :--- | :--- |
| `/status` | Live survival snapshot (PSI, CPU/load/steal, memory trend, disk/inodes) |
| `/scan` | Immediate deterministic exposure, service, intrusion, and survival scan |
| `/hunt` | On-demand AI threat hunt |
| `/ports` / `/services` | Listening socket audit and systemd/Docker health |
| `/work [dur]` | Open quiet deploy/maintenance window (never mutes critical/tamper) |
| `/addnode [name]` | Generate one-time Ed25519 enrollment token (hub role) |
| `/undo <id>` | Revert a journaled remediation action |
| `<free text>` | Direct read-only Q&A with the AI engine |

Inline buttons on incident alerts provide one-tap **Resolve**, **Trust**, **Mute**, **Disable Service**, **Undo**, **Not Me (Ban IP)**, and **Cloud Firewall Lock / Snapshot + Power Off**.

---

## Security Guarantees

- **Anti-lockout PolicyGuard** — Protects loopback, active SSH client IPs, Tailscale (`100.64.0.0/10`), active WireGuard management networks, PID 1, `sshd`, `systemd`, `vigil`, `tailscaled`, and the detected SSH port.
- **Owner SSH fingerprint whitelist** — `vigil setup` captures SHA256 fingerprints from `~/.ssh/authorized_keys` and `/root/.ssh/authorized_keys` to distinguish owner logins from intrusion.
- **No arbitrary shell tool** — The AI engine can only invoke 15 typed read-only tools and 8 guarded, reversible action tools.
- **Automatic redaction** — API keys, bearer tokens, JWTs, PEM blocks, DSN passwords, and high-entropy secrets are replaced with `[REDACTED:<class>:<hash8>]` before leaving the host or entering logs/exports.
- **Dead-Man's Switch & Undo journal** — Network mutations persist rollback snapshots (`0600`), keep a 24h Undo window, and auto-revert if unconfirmed.
- **Dual-pass prompt injection defense** — Pass 1 sanitizes raw evidence strictly tool-free; Pass 2 operates only on structured `SanitizedEvidence` JSON.
- **Lightweight vulnerability scanning (no Trivy)** — Inspects installed packages and Go binaries via `debug/buildinfo`, querying OSV.dev and CISA KEV directly with exposed-port correlation.
- **Tamper-evident witness chain** — Nodes sign append-only hash-chained events with Ed25519; key drift, binary SHA256 changes, seq gaps, and missed heartbeats raise critical alerts on the hub.

---

## CLI Reference

```text
▲ vigil <command> [flags]

  start          Run daemon in configured role (solo, hub, or node)
  setup          Configure vigil interactively or via flags
  status         Show survival snapshot, ports, services, and spend
  scan           Run immediate deterministic security & survival scan
  hunt           Run AI threat hunt (or deterministic summary)
  vulns          Inventory packages/binaries and check OSV.dev + CISA KEV
  doctor         Verify host capabilities, config perms, and integrations
  work [dur]     Open a quiet deploy/maintenance window (default 30m)
  undo <id>      Revert a journaled remediation action
  version        Print version, commit, and build date

Global flags:
  -c, --config <path>   Config path (default /etc/vigil/config.yaml, fallback ~/.config/vigil/config.yaml)
```

---

## Build from Source

```sh
git clone https://github.com/Dreamer0iQ/vigil.git
cd vigil
make build        # builds static ./vigil
make build-linux  # dist/vigil-linux-{amd64,arm64}.tar.gz + checksums.txt
make test         # go test -race -count=1 ./...
make vet          # go vet ./...
```
