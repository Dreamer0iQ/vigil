# Deployment Guide

This guide covers production deployment of PostgreSQL 16, TLS termination (including SSE and WebSocket proxying), Tailscale access, and systemd hardening.

## 1. PostgreSQL 16 (`solo` and `hub` only)

`node` sensors are completely stateless and do **not** require PostgreSQL.

### Quick Start via Docker Compose

```sh
cp .env.example .env
# Edit .env and set a strong POSTGRES_PASSWORD
docker compose up -d postgres
```

By default, `docker-compose.yml` binds PostgreSQL strictly to `127.0.0.1:5432` and persists data in the `vigil_pgdata` volume with an active `pg_isready` healthcheck.

### DSN & Connection Tuning

Pass the DSN via `VIGIL_DATABASE_URL` (takes precedence over YAML fields; `DATABASE_URL` is also checked as fallback) or configure `database.*` in `/etc/vigil/config.yaml`:

```yaml
database:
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

- **TLS (`sslmode`)**: Use `sslmode=prefer` for local loopback PostgreSQL instances (automatically negotiates TLS when the server supports it) and `sslmode=require` (or `verify-full` with a pinned CA) for any remote or multi-host PostgreSQL deployment. Avoid `sslmode=disable` outside isolated local dev containers.
- Schema migrations, periodic retention pruning, and the append-only `trg_event_chain_append_only` (`BEFORE UPDATE OR DELETE`) + `trg_event_chain_no_truncate` (`BEFORE TRUNCATE`) triggers run automatically and idempotently on startup (`internal/store/`). `event_chain` rows are never pruned by retention so witness integrity remains intact.

### Least-Privilege Runtime Role (`event_chain` Trigger Protection)

To ensure that a compromised runtime database credential cannot `DROP TRIGGER` or `ALTER TABLE event_chain` to tamper with witness history, separate schema ownership from the daemon's runtime role:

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

Run schema upgrades once with the owner role (`vigil_migrator`) via the dedicated `vigil migrate` CLI command, then point the long-running `vigil` service (`VIGIL_DATABASE_URL`) at `vigil_runtime`:

```sh
# Run idempotent PostgreSQL schema migrations under advisory lock (no statement_timeout) and exit 0
VIGIL_DATABASE_URL="postgres://vigil_migrator:password@127.0.0.1:5432/vigil?sslmode=prefer" vigil migrate
```

Because `vigil_runtime` does not own `event_chain` and holds no `TRIGGER` or `SUPERUSER` privilege, PostgreSQL blocks `DROP TRIGGER`, `DISABLE TRIGGER`, `ALTER TABLE`, `UPDATE`, `DELETE`, and `TRUNCATE` on `event_chain`.

### Automated Backups & `event_chain` Archival

```sh
# Logical backup (compressed custom format)
pg_dump --format=custom --file="/var/backups/vigil-$(date -u +%Y%m%d).dump" "$VIGIL_DATABASE_URL"

# Verify archive readability
pg_restore --list "/var/backups/vigil-$(date -u +%Y%m%d).dump" >/dev/null

# Restore into a fresh empty database
pg_restore --clean --if-exists --dbname="$VIGIL_DATABASE_URL" /var/backups/vigil-YYYYMMDD.dump
```

Retention & archival guidance:
- Copy encrypted backups off-host (e.g., object storage or secondary VPS) so witness history survives host loss.
- `event_chain` rejects `UPDATE`, `DELETE`, and `TRUNCATE` at the database trigger layer — do **not** attempt `TRUNCATE event_chain` on a live database.
- For long-term cold archival of older hash-chain segments, export verified slices with `psql` or `pg_dump` before storing them in immutable off-host storage (e.g. S3 Object Lock):

```sh
# Export an immutable CSV/JSONL archive of event_chain entries for cold storage
psql "$VIGIL_DATABASE_URL" -c "\copy (SELECT * FROM event_chain WHERE ts < NOW() - INTERVAL '90 days' ORDER BY node_id, seq) TO '/var/backups/event_chain-archive.csv' WITH (FORMAT csv, HEADER true)"
sha256sum /var/backups/event_chain-archive.csv > /var/backups/event_chain-archive.csv.sha256

# Or dump event_chain as a standalone verifiable pg_dump archive
pg_dump --format=custom --table=event_chain --file="/var/backups/event_chain-$(date -u +%Y%m%d).dump" "$VIGIL_DATABASE_URL"
```

## 2. Native TLS, Auto-TLS & Reverse Proxy

- **Hub Auto-TLS (`hub.auto_tls: true`)** — Generates and persists a 10-year Root CA (`ca.crt`) and 365-day hot-reloading leaf chain (`tls.crt`) automatically for the Hub WebSocket listener (`:8443`). Nodes verify both the pinned Ed25519 hub identity (`hub.pinned_hub_fp`) and the pinned CA fingerprint (`hub.hub_tls_cert_fp`, passable at enrollment via `--tls-fp`). Plaintext WebSocket requires explicitly setting `hub.allow_insecure_ws: true` (e.g., behind a local TLS reverse proxy or Tailscale).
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

By default, the Web UI listens on `127.0.0.1:9090` and the Hub WebSocket server listens on `:8443` (`/ws`, `/health`). Terminate public TLS with Caddy or Nginx if not using native TLS.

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

# Hub WebSocket endpoint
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
- Enroll nodes against `ws://100.x.y.z:8443/ws` or TLS via MagicDNS (`wss://hub.tailnet.ts.net/ws`) — Ed25519 challenge-response and hub fingerprint pinning apply on top of transport security.

## 4. systemd Hardening

`vigil setup` generates a hardened unit file at `/etc/systemd/system/vigil.service` with resource limits designed to keep the daemon alive under host stress without starving workloads:

```ini
MemoryMax=512M   # 512M for solo/hub; 192M for node
CPUQuota=15%
OOMScoreAdjust=-500
NoNewPrivileges=false
ProtectSystem=full
PrivateTmp=false
```

Enable and verify:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vigil
sudo systemctl status vigil
vigil doctor
```

> `NoNewPrivileges=false` is intentional where privileged remediation or `fanotify` / systemd / firewall helpers are needed on Linux hosts. On unprivileged or container-only deployments, the container image runs as `nonroot:nonroot` (`65532:65532`) on `gcr.io/distroless/static-debian12:nonroot` (see `Dockerfile`).

## 5. Docker Container Run

Build locally from the digest-pinned multi-stage distroless `Dockerfile`:

```sh
docker build -t vigil:local .
docker run --rm -p 127.0.0.1:9090:9090 \
  -e VIGIL_DATABASE_URL="postgres://vigil_runtime:password@host.docker.internal:5432/vigil?sslmode=prefer" \
  -e VIGIL_WEB_TOKEN="replace-with-strong-random-token" \
  -v /etc/vigil:/etc/vigil:ro \
  -v vigil_state:/var/lib/vigil \
  vigil:local start
```

The runtime image is a shell-free `gcr.io/distroless/static-debian12:nonroot` container running as `nonroot` (`65532:65532`), exposes `9090` (Web UI) and `8443` (Hub WS), and defines a pure-Go `HEALTHCHECK` (`["/bin/vigil", "healthcheck"]`) that probes `/api/health` over HTTP or locally configured HTTPS. For remote PostgreSQL servers, use `sslmode=require` (or `verify-full`).
