# Deployment Guide

This guide covers production deployment of storage backends (SQLite WAL and PostgreSQL 16), `/etc/vigil/vigil.env` secret delivery, `event_chain` verification and archival, TLS termination (including SSE and WebSocket proxying), Tailscale access, systemd hardening, Hub-only Docker deployment, and release signature verification.

## 1. Storage Backends (`solo` and `hub` only)

`node` sensors are completely stateless and require **no** database.

| Role | Default Database | Opt-In Alternative |
| :--- | :--- | :--- |
| `solo` (1 VPS) | **SQLite (`modernc.org/sqlite`, WAL mode, `CGO_ENABLED=0`)** at `/var/lib/vigil/vigil.db` — zero Docker or PostgreSQL required | PostgreSQL 16 (`--db-driver postgres` or `VIGIL_DATABASE_URL`) |
| `hub` (fleet) | **PostgreSQL 16 (`pgx/v5`)** — recommended for concurrent multi-node ingest and role separation | SQLite (`--db-driver sqlite`) for small homelabs (`<= ~10` nodes) |
| `node` (sensor) | **None** | — |

### SQLite WAL (`solo` default, small-homelab `hub` opt-in)

Pure-Go SQLite (`modernc.org/sqlite`, zero CGO) is enabled out of the box for `solo` installs with WAL mode, `0600` file permissions, split read/write pooling, and append-only `event_chain` triggers (`trg_event_chain_no_update`, `trg_event_chain_no_delete`).

```yaml
database:
  driver: sqlite               # default for solo; opt-in for small homelab hub (<= ~10 nodes)
  path: /var/lib/vigil/vigil.db # or VIGIL_DB_PATH
```

Run schema migrations explicitly anytime:

```sh
sudo vigil migrate --db-driver sqlite --db-path /var/lib/vigil/vigil.db
```

### PostgreSQL 16 Quick Start via Docker Compose (`hub` default, `solo` opt-in)

```sh
cp .env.example .env
# Edit .env and set a strong POSTGRES_PASSWORD (required — docker compose fails fast if unset)
docker compose up -d postgres
```

By default, `docker-compose.yml` requires `POSTGRES_PASSWORD` (no default password), binds PostgreSQL strictly to `127.0.0.1:5432` on the `vigil_net` bridge network, defaults `POSTGRES_SSLMODE` to `disable` only for that isolated local bridge (set `POSTGRES_SSLMODE=require` for external Postgres), and persists data in the `vigil_pgdata` volume with an active `pg_isready` healthcheck.

### DSN & Connection Tuning

Pass the DSN via `VIGIL_DATABASE_URL` in `/etc/vigil/vigil.env` (takes precedence over YAML fields; `DATABASE_URL`, `VIGIL_DB_DRIVER`, and `VIGIL_DB_PATH` are also supported) or configure `database.*` in `/etc/vigil/config.yaml`:

```yaml
database:
  driver: postgres
  host: 127.0.0.1
  port: 5432
  user: vigil_runtime
  name: vigil
  sslmode: prefer # use require or verify-full for remote/networked databases
  max_conns: 10
  retention_metrics_days: 14
  retention_steps_days: 30
  retention_usage_days: 90
  retention_incidents_days: 90
```

- **TLS (`sslmode`)**: Use `sslmode=prefer` for local loopback PostgreSQL instances (automatically negotiates TLS when the server supports it) and `sslmode=require` (or `verify-full` with a pinned CA) for any remote or multi-host PostgreSQL deployment. Avoid `sslmode=disable` outside isolated local Docker bridge networks.
- Schema migrations, periodic retention pruning, and append-only `event_chain` triggers (PostgreSQL `trg_event_chain_append_only` + `trg_event_chain_no_truncate`; SQLite `trg_event_chain_no_update` + `trg_event_chain_no_delete`) run automatically and idempotently on startup (`internal/store/`). `event_chain` rows are never pruned by retention so witness integrity remains intact.

### Least-Privilege Runtime Role (`event_chain` Trigger Protection)

To ensure that a compromised runtime database credential cannot `DROP TRIGGER` or `ALTER TABLE event_chain` to tamper with witness history on PostgreSQL 16, separate schema ownership from the daemon's runtime role:

```sql
-- 1. Run as a PostgreSQL superuser once after initial schema migration by the owner role (`vigil_migrator`):
CREATE ROLE vigil_runtime LOGIN PASSWORD 'replace-with-strong-runtime-password';

-- 2. Grant DML on application tables WITHOUT table ownership or TRIGGER/DDL privileges:
GRANT USAGE ON SCHEMA public TO vigil_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO vigil_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO vigil_runtime;

-- 3. Restrict event_chain to append-only writes at the role privilege layer as well:
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE event_chain FROM vigil_runtime;
GRANT SELECT, INSERT ON TABLE event_chain TO vigil_runtime;

-- 4. Ensure future tables created by vigil_migrator remain accessible to vigil_runtime without ownership:
ALTER DEFAULT PRIVILEGES FOR ROLE vigil_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO vigil_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE vigil_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO vigil_runtime;
```

Run schema upgrades once with the owner role (`vigil_migrator`) via the dedicated `vigil migrate` CLI command, then point the long-running `vigil` service (`VIGIL_DATABASE_URL` in `/etc/vigil/vigil.env`) at `vigil_runtime`:

```sh
# Run idempotent PostgreSQL schema migrations under advisory lock (no statement_timeout) and exit 0
VIGIL_DATABASE_URL="postgres://vigil_migrator:password@127.0.0.1:5432/vigil?sslmode=prefer" vigil migrate
```

Because `vigil_runtime` does not own `event_chain` and holds no `TRIGGER` or `SUPERUSER` privilege, PostgreSQL blocks `DROP TRIGGER`, `DISABLE TRIGGER`, `ALTER TABLE`, `UPDATE`, `DELETE`, and `TRUNCATE` on `event_chain`.

### Automated Backups, `event_chain` Verification & Archival

```sh
# Cryptographically verify a node's full Ed25519 hash chain (works on SQLite and PostgreSQL)
sudo vigil chain verify <node-id>

# Export a verifiable cold-storage archive through sequence N before off-host upload (e.g., S3 Object Lock)
sudo vigil archive-chain <node-id> --through-seq <N> --out /var/backups/event_chain-<node-id>.jsonl.gz
```

PostgreSQL logical backup & restore:

```sh
# Logical backup (compressed custom format)
pg_dump --format=custom --file="/var/backups/vigil-$(date -u +%Y%m%d).dump" "$VIGIL_DATABASE_URL"

# Verify archive readability
pg_restore --list "/var/backups/vigil-$(date -u +%Y%m%d).dump" >/dev/null

# Restore into a fresh empty database
pg_restore --clean --if-exists --dbname="$VIGIL_DATABASE_URL" /var/backups/vigil-YYYYMMDD.dump
```

Retention & archival guidance:
- Copy encrypted backups and `vigil archive-chain` outputs off-host (e.g., object storage or secondary VPS) so witness history survives host loss.
- `event_chain` rejects `UPDATE`, `DELETE`, and `TRUNCATE` at the database trigger layer — do **not** attempt `TRUNCATE event_chain` or in-place `DELETE` on a live database.

## 2. Native TLS, Auto-TLS & Reverse Proxy

- **Hub Auto-TLS (`hub.auto_tls: true`)** — Generates and persists a 10-year Root CA (`ca.crt`) and 365-day hot-reloading leaf chain (`tls.crt`) automatically for the Hub WebSocket listener (`:8443`). Nodes verify both the pinned Ed25519 hub identity (`hub.pinned_hub_fp`) and the pinned CA fingerprint (`hub.hub_tls_cert_fp`, passable at enrollment via `--tls-fp`).
- **Native Web UI TLS** — Set `web.tls_cert_path` and `web.tls_key_path` in `/etc/vigil/config.yaml` to serve the Web UI and `/metrics` over HTTPS directly without a separate proxy (certificates hot-reload automatically on renewal).
- **Trusted Reverse Proxies (`web.trusted_proxies`)** — By default, `X-Forwarded-For` (parsed right-to-left to block leftmost spoofing) is trusted only from loopback (`127.0.0.1` / `::1`). When running behind a containerized or non-loopback reverse proxy (e.g., Docker bridge Caddy/Nginx or load balancer), list its IP or CIDR prefixes explicitly:

```yaml
web:
  listen: 0.0.0.0:9090
  trusted_proxies:
    - 172.18.0.0/16
    - 10.0.0.10
```

- **Prometheus `/metrics`** — Scrape `GET /metrics` with `Authorization: Bearer <VIGIL_WEB_TOKEN>` (default, fail-closed), or set `web.metrics_public: true` only when `web.listen` is bound to loopback/private mesh.

### Required Hub Config Behind a Local TLS Reverse Proxy

By default, the Hub serves TLS on `:8443` (`hub.auto_tls: true`). When terminating public TLS at a local Caddy or Nginx reverse proxy and forwarding plain HTTP/WS to loopback `127.0.0.1:8443`, you **must** bind the Hub listener to loopback and disable Hub Auto-TLS in `/etc/vigil/config.yaml`:

```yaml
hub:
  listen: 127.0.0.1:8443
  auto_tls: false
  allow_insecure_ws: true
```

> Never set `hub.allow_insecure_ws: true` on a public `0.0.0.0:8443` bind. Always keep `hub.listen: 127.0.0.1:8443` behind the TLS proxy (and configure `web.trusted_proxies` if your proxy is not on loopback).

### Caddy

```caddyfile
vigil.example.com {
    reverse_proxy 127.0.0.1:9090 {
        flush_interval -1
    }
}

hub.example.com {
    reverse_proxy /ws 127.0.0.1:8443
    reverse_proxy /health 127.0.0.1:8443
}
```

`flush_interval -1` ensures the Server-Sent Events stream (`GET /api/stream`) delivers events immediately without buffering.

### Nginx

```nginx
# Web UI + SSE stream
server {
    listen 443 ssl http2;
    server_name vigil.example.com;

    ssl_certificate     /etc/letsencrypt/live/vigil.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vigil.example.com/privkey.pem;

    location /api/stream {
        proxy_pass http://127.0.0.1:9090;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        chunked_transfer_encoding on;
    }

    location / {
        proxy_pass http://127.0.0.1:9090;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

# Hub WebSocket endpoint (requires hub.listen: 127.0.0.1:8443, hub.auto_tls: false, hub.allow_insecure_ws: true)
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl http2;
    server_name hub.example.com;

    ssl_certificate     /etc/letsencrypt/live/hub.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/hub.example.com/privkey.pem;

    location /ws {
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    location /health {
        proxy_pass http://127.0.0.1:8443/health;
    }
}
```

## 3. Private Mesh Networking (Tailscale)

Keeping the Web UI and Hub WebSocket inside a Tailscale tailnet eliminates public exposure altogether:

- `PolicyGuard` treats `100.64.0.0/10` (Tailscale CGNAT range) as a protected management network so automated firewall actions will never cut off tailnet access.
- Bind `web.listen` to your Tailscale IP (e.g., `100.x.y.z:9090`) or keep `127.0.0.1:9090` behind `tailscale serve`.
- **TLS over Tailscale (recommended):** keep `hub.auto_tls: true` (or terminate via `tailscale serve` MagicDNS `wss://hub.tailnet.ts.net/ws`) so nodes connect over `wss://` with fail-closed TLS verification.
- **Plaintext `ws://` over Tailscale WireGuard:** if you prefer direct `ws://100.x.y.z:8443/ws` without TLS, explicitly configure the Hub with `hub.listen: 100.x.y.z:8443`, `hub.auto_tls: false`, and `hub.allow_insecure_ws: true` (and set `hub.allow_insecure_ws: true` on enrolled nodes). Ed25519 challenge-response and hub fingerprint pinning still apply on top of WireGuard.

## 4. systemd Hardening, `/etc/vigil/vigil.env` & Fleet Upgrades

`vigil setup` generates a hardened unit file at `/etc/systemd/system/vigil.service` with resource limits designed to keep the daemon alive under host stress without starving workloads:

```ini
EnvironmentFile=-/etc/vigil/vigil.env
After=postgresql.service docker.service
MemoryMax=512M   # 512M for solo/hub; 192M for node
CPUQuota=15%
OOMScoreAdjust=-500
NoNewPrivileges=false
ProtectSystem=full
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectClock=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
PrivateTmp=false
```

- **Secret storage (`/etc/vigil/vigil.env`)**: Keep `VIGIL_API_KEY`, `VIGIL_TG_TOKEN`, `VIGIL_WEB_TOKEN`, `VIGIL_DATABASE_URL`, and `VIGIL_CLOUD_TOKEN` in `/etc/vigil/vigil.env` (`chmod 0600`) rather than plaintext YAML. `vigil.service` loads it automatically via `EnvironmentFile=-/etc/vigil/vigil.env`, and the intrusion watcher fires a critical `MAYDAY` on any unauthorized read.
- **Planned node binary upgrades**: Authorize the new binary SHA-256 on the Hub BEFORE restarting remote nodes:

```sh
# Single node
sudo vigil nodes re-pin <node-id> --sha256 <hex>

# Entire fleet at once
sudo vigil nodes re-pin --all --sha256 <hex>
```

For in-place binary upgrades using the built-in self-updater:

```sh
# Check if a newer GitHub Release exists
vigil upd --check

# Update laptop client (macOS/Linux/Windows) or daemon host (`solo`/`hub`/`node`)
sudo vigil upd                  # Linux host (add --require-signature for strict Cosign/gh check)
sudo vigil upd --auto-restart   # Non-interactive node upgrade after running `vigil nodes re-pin` on the Hub
```

> Passive update checks query GitHub Releases once every 12 hours (`dev` builds skip automatically). Set `VIGIL_NO_UPDATE_CHECK=1` to disable passive release notifications in CLI, TUI, Web `/api/overview`, and Telegram.

Enable and verify:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vigil
sudo systemctl status vigil
vigil doctor
```

> `NoNewPrivileges=false` is intentional where privileged remediation or `fanotify` / systemd / firewall helpers are needed on Linux hosts (`solo` and `node` modes require native Linux systemd installation).

## 5. Docker Container Run (Hub-Only Control Plane)

The official distroless nonroot container image (`gcr.io/distroless/static-debian12:nonroot`, UID `65532:65532`, zero shell/OS tools) is **Hub-only**: it sets `ENV VIGIL_ROLE=hub` and `ENV VIGIL_WEB_LISTEN=0.0.0.0:9090`, passes `--config /etc/vigil/config.yaml` to both `CMD` and `HEALTHCHECK`, and acts as a central control plane for remote native Linux nodes. For local host monitoring (`solo` or `node`), install natively on Linux with systemd.

### Recommended: Docker Compose (Hub + PostgreSQL 16 on `vigil_net`)

```sh
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD (required), VIGIL_WEB_TOKEN, and optional VIGIL_API_KEY / VIGIL_TG_TOKEN
docker compose --profile app up -d
```

`docker-compose.yml` requires `POSTGRES_PASSWORD` (failing fast if unset), pins the Hub image tag (`ghcr.io/dreamer0iq/vigil:${VIGIL_VERSION:-v0.5.1}${VIGIL_IMAGE_DIGEST:-}`, set `VIGIL_IMAGE_DIGEST=@sha256:...` for immutable digest pinning; no `:latest`), connects `vigil` and digest-pinned `postgres:16-alpine` on the shared `vigil_net` bridge network (defaulting `POSTGRES_SSLMODE` to `disable` only on that isolated local bridge — set `POSTGRES_SSLMODE=require` for external Postgres), persists Ed25519 keys/TLS state in the named volume `vigil_state:/var/lib/vigil`, and publishes `8443:8443` (Hub WebSocket) and `127.0.0.1:9090:9090` (Web UI).

### Local Build & Standalone `docker run`

```sh
docker build -t vigil:local .
docker network create vigil_net

# Start PostgreSQL 16 on the shared network (skip if already running on vigil_net)
docker run -d --name vigil-postgres --network vigil_net --restart unless-stopped \
  -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD="replace-with-strong-password" -e POSTGRES_DB=vigil \
  -v vigil_pgdata:/var/lib/postgresql/data \
  postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93

# Run Hub-only distroless container (nonroot UID 65532)
docker run -d --name vigil --network vigil_net --restart unless-stopped \
  -p 8443:8443 -p 127.0.0.1:9090:9090 \
  -e VIGIL_ROLE=hub \
  -e VIGIL_WEB_LISTEN=0.0.0.0:9090 \
  -e VIGIL_DATABASE_URL="postgres://vigil:replace-with-strong-password@vigil-postgres:5432/vigil?sslmode=disable" \
  -e VIGIL_WEB_TOKEN="replace-with-strong-random-token" \
  -v vigil_state:/var/lib/vigil \
  vigil:local
```

The container defines a pure-Go `HEALTHCHECK` (`["/bin/vigil", "healthcheck", "--config", "/etc/vigil/config.yaml"]`) and creates `/etc/vigil` and `/var/lib/vigil` with `0700` permissions owned by `65532:65532`. If you bind-mount a custom `/etc/vigil/config.yaml`, ensure the file is readable by UID `65532`. For external PostgreSQL servers outside Docker, use `sslmode=require` (or `verify-full`).

## 6. Release Verification (Sigstore Cosign & GitHub Attestations)

Every tagged GitHub Release publishes `checksums.txt`, its keyless Sigstore Cosign bundle `checksums.txt.bundle` (signed via GitHub Actions OIDC), a CycloneDX SBOM (`vigil-sbom.cdx.json`), and GitHub build provenance attestations.

- **Automatic verification in `scripts/install.sh`**: After verifying the archive SHA-256 against `checksums.txt`, the installer fetches `checksums.txt.bundle` and verifies it fail-closed via `cosign` if installed, or falls back to fail-closed `gh attestation verify` when `gh` (with attestation support) is installed.
- **Strict fail-closed mode (`--require-signature`)**: Pass `--require-signature` so installation aborts unless either `cosign` or `gh` (with attestation support) is installed and succeeds:

```sh
curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sh -s -- --require-signature
```

- **Manual verification**:

```sh
cosign verify-blob \
  --bundle checksums.txt.bundle \
  --certificate-identity-regexp "^https://github.com/Dreamer0iQ/vigil/.github/workflows/release.yml@refs/tags/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
```
