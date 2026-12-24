# Documentation

Operational guides and architecture references for **vigil**.

## Index

| Document | Contents |
| :--- | :--- |
| [architecture.md](architecture.md) | 4-layer defense model, Hub↔Node wire protocol, Ed25519 pinning, `event_chain` hash-chain, 26 typed tools, and Cloud Kill-Switch |
| [deployment.md](deployment.md) | SQLite WAL & PostgreSQL 16 setup, `vigil.env`, `event_chain` verification & archival, Hub-only Docker, Caddy/Nginx TLS reverse proxy, Tailscale, and systemd hardening |
| [providers-and-budget.md](providers-and-budget.md) | Built-in and OpenAI-compatible LLM providers, prompt caching, Tier 2 escalation, daily USD budget cap, and Tier-0 fallback |
| [../SECURITY.md](../SECURITY.md) | Threat model, cryptographic guarantees, dual-pass prompt-injection guard, anti-lockout rules, and vulnerability reporting |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Development workflow, test suite commands, and repository security invariants |
| [../CHANGELOG.md](../CHANGELOG.md) | Version history and release notes |

## Resource Footprint

Typical runtime targets for the single static binary (`CGO_ENABLED=0`) under the default systemd unit limits (`MemoryMax=512M` (`192M` for `node`), `CPUQuota=15%`, `OOMScoreAdjust=-500`):

| Role | Binary | Database | LLM Key | Inbound Ports | Typical RAM | Disk State |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `solo` | Single Go binary (native systemd) | **SQLite (WAL, pure-Go)** default; opt-in PostgreSQL 16 (`--db-driver postgres`) | Optional | `127.0.0.1:9090` (Web UI) | ~25–65 MB (zero external DB) | Config, `/etc/vigil/vigil.env`, `/var/lib/vigil/vigil.db`, undo journal, redacted evidence |
| `hub` | Single Go binary (native systemd or Hub-only Docker) | **PostgreSQL 16 (`pgx/v5`)** default; opt-in SQLite (`--db-driver sqlite`, small homelabs `<= ~10` nodes) | Optional | `:8443` (WS), `127.0.0.1:9090` | ~30–75 MB (plus PostgreSQL) | Config, `/etc/vigil/vigil.env`, Ed25519 hub key, evidence |
| `node` | Single Go binary (native systemd) | **None** | **None** | **None** (outbound dial) | ~12–30 MB | Config, Ed25519 node key, local journal |

> `vigil` sets `OOMScoreAdjust=-500` so the kernel keeps the sentinel alive during memory pressure while it diagnoses or reports OOM storms.

## Troubleshooting FAQ

### `vigil doctor` warns that `fanotify` is unavailable

`fanotify` with kernel PID attribution requires Linux kernel support and elevated capabilities (typically `CAP_SYS_ADMIN` / root). When unavailable or unprivileged, vigil automatically falls back to `inotify` for canary file monitoring without failing startup.

### Web UI prompts for a token after restart

When neither `web.auth_token` in YAML nor `VIGIL_WEB_TOKEN` in the environment is configured, vigil generates a fresh random ephemeral token on every boot (fail-closed). Set `VIGIL_WEB_TOKEN` in `/etc/vigil/vigil.env` (`0600`, loaded automatically by `vigil.service` via `EnvironmentFile=-/etc/vigil/vigil.env`) for stable browser sessions.

### Node fails to connect to Hub (`pinned_hub_fp` mismatch)

Verify the exact fingerprint printed by the hub on startup or in **Nodes → Add Node**. If the hub key was intentionally rotated, update `hub.pinned_hub_fp` on the node and restart `vigil`. Never bypass fingerprint pinning in production.

### Telegram bot ignores commands or language preference

`telegram.allowed_chat_ids` is strictly fail-closed. Confirm your numeric chat ID is listed in `config.yaml` and that `VIGIL_TG_TOKEN` is loaded in `/etc/vigil/vigil.env` (or the daemon environment). Set `telegram.lang: en` (default) or `ru` (or `VIGIL_LANG`) to control Telegram alert and command localization.

### Planned node upgrade triggers a binary tamper alert

When upgrading a remote `vigil` node binary, authorize the new binary hash on the hub BEFORE restarting `vigil.service` with `vigil nodes re-pin <node-id> --sha256 <hex>` — or authorize an entire fleet at once with `vigil nodes re-pin --all --sha256 <hex>` (or **Nodes → Re-pin binary hash** in the Web UI) — so the next authenticated handshake pins the upgraded binary cleanly.

### Verifying or archiving the `event_chain` ledger

Verify any node's Ed25519 hash chain with `vigil chain verify <node-id>`, and export immutable cold-storage slices with `vigil archive-chain <node-id> --through-seq <N> --out <file>`.

### SSE live stream freezes behind Nginx

Ensure `proxy_buffering off;` and `proxy_read_timeout 3600s;` are configured on `/api/stream` (and `Connection ""` with `proxy_http_version 1.1`). See [deployment.md](deployment.md).

### Scraping Prometheus `/metrics` returns 401

`GET /metrics` enforces the same bearer/cookie authentication as the REST API by default. Pass `Authorization: Bearer <token>` in your Prometheus `scrape_config`, or set `web.metrics_public: true` when listening strictly on loopback or a private Tailscale interface.

### Daily LLM budget exceeded

Once `llm_usage` spend for the current UTC day reaches `provider.daily_budget_usd`, the router returns `ErrBudgetExceeded` and vigil transparently falls back to deterministic Tier-0 triage. Raise `daily_budget_usd` or inspect token usage with `/cost` in Telegram or **Settings → Providers & Budget** in the Web UI.
