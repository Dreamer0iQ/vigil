# Architecture

**vigil** is a pure-Go (`CGO_ENABLED=0`) security, survival, and intrusion witness platform running across four independent defense layers — available both as privilege-separated binaries (`vigil-execd`, `vigil-agent`, `vigil-hub`, `vigil-cli`) and as a backward-compatible single binary (`vigil`) in `solo`, `hub`, or `node` mode. See [SECURITY.md](../SECURITY.md) for the complete Threat Model, trust boundaries, and non-goals.

## Privilege Separation Overview

Native Linux `.deb`/`.rpm` deployments (`deploy/nfpm/`, `deploy/systemd/`) isolate privileged kernel/firewall actions from network-facing control planes and collectors:

| Binary | Role & Privileges | Boundary & Allowed Imports |
| :--- | :--- | :--- |
| `vigil-execd` (`cmd/vigil-execd/`, `internal/execd/`) | Minimal privileged action & optional `fanotify` helper (`CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_KILL`, `IPAddressDeny=any`, `AF_UNIX`/`AF_NETLINK` only) | Listens on `/run/vigil/execd.sock` (`0660`), verifies peer UID via Linux `SO_PEERCRED`, enforces `PolicyGuard` + `DecodeStrictLowerArgs` on every RPC; zero Web/Telegram/LLM/Cloud/Hub/Store/`net/http` imports |
| `vigil-agent` (`cmd/vigil-agent/`) | Unprivileged Linux node sensor (`User=vigil`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, empty `CapabilityBoundingSet`) | Runs zero-token collectors, local spool, and outbound Hub WebSocket client; delegates privileged mutations to `vigil-execd` over `--execd-socket`; zero Web/Telegram/LLM/Cloud/TUI imports |
| `vigil-hub` (`cmd/vigil-hub/`) | Unprivileged Hub control plane (`User=vigil`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, empty `CapabilityBoundingSet`, `ReadWritePaths=/var/lib/vigil /etc/vigil`) | Hosts Web UI, Telegram bot, dual-pass LLM triage, Hub WebSocket server, `event_chain` store, and Cloud Kill-Switch without root privileges |
| `vigil-cli` (`cmd/vigil-cli/`) | Cross-platform (`linux`, `darwin`, `windows`) SSH key-only TUI & CLI | Remote operator client only; zero collector/store/hub-server/web/telegram/agent/cloud/`execd` imports |

## 4-Layer Defense Model

| Layer | Component | Responsibility | Trust Boundary |
| :--- | :--- | :--- | :--- |
| 1 | Perimeter (`UFW` / `nftables` + CrowdSec) | Drop abusive traffic and automated scanners at the kernel/network boundary | Host firewall |
| 2 | `vigil-node` (`internal/collector/`, `internal/policy/`, `internal/tools/`) | Zero-token deterministic collectors, `fanotify`/`inotify` canaries, `PolicyGuard`, typed action runner, local undo journal | Zero DB creds, zero LLM keys, zero Telegram tokens, no inbound ports |
| 3 | `vigil-hub` (`internal/hub/`, `internal/store/`, `internal/agent/`, `internal/web/`, `internal/telegram/`) | Witness verification, append-only ledger (PostgreSQL 16 default for `hub`; pure-Go SQLite WAL default for `solo`, opt-in for small homelabs `<= ~10` nodes), dual-pass AI triage, Telegram bot, embedded Vercel/Geist Web UI | Separate witness host with isolated secrets (`/etc/vigil/vigil.env`) |
| 4 | Cloud Kill-Switch (`internal/cloud/`) | Out-of-band Firewall Lock, Snapshot, and Power Off via Hetzner, Proxmox, or signed Webhook | Independent cloud control plane outside the monitored OS |

## Collectors (0-Token Deterministic Layer)

Collectors in `internal/collector/` run on configurable intervals (`intervals.*`) with zero LLM cost:

| Collector | Default Interval | Signals |
| :--- | :--- | :--- |
| Survival | `10s` (`survival_sec`) | Linux PSI (CPU/mem/IO stall), load average, CPU steal, memory trend, OOM kills, disk and inode exhaustion |
| Exposure | `30s` (`exposure_sec`) | Listening TCP/UDP sockets, unexpected public binds, open-proxy/SSRF checks, firewall drift |
| Services | `30s` (`services_sec`) | `systemd` unit health and Docker container states/risks |
| Intrusion | `60s` (`intrusion_sec`) | Persistence checks, SSH key acceptance vs owner whitelist, `fanotify`/`inotify` canary, `/etc/vigil`, and `/etc/vigil/vigil.env` tamper watchers |
| DDoS / Logs | `15s` (`ddos_sec`) | Rate spikes, auth brute-force bursts, log integrity gaps |
| Vulnerabilities | `6h` (`vulns_hours`) | `dpkg`/`apk`/`rpm` packages and Go binaries parsed via `debug/buildinfo` (without executing them), queried directly against `api.osv.dev/v1/querybatch` and the CISA KEV catalog, correlated against exposed listening ports |

## Hub ↔ Node Wire Protocol

Nodes dial outbound over WebSocket (`/ws`, default hub listener `:8443`; health probe at `/health`). All frames use a JSON `Envelope` defined in `internal/hub/`:

```json
{
  "type": "event",
  "id": "evt_...",
  "node_id": "prod-eu-1",
  "ts": "2026-12-20T12:00:00Z",
  "payload": {},
  "signature": "<base64-ed25519>"
}
```

### Message Types

| Type | Direction | Purpose |
| :--- | :--- | :--- |
| `challenge` | Hub → Node | Sends a single-use random `nonce`, `hub_pubkey`, and `hub_pubkey_fp` immediately after WebSocket upgrade |
| `hello` | Node → Hub | Proves Ed25519 key possession over canonicalized fields (`node_id`, `node_name`, `pubkey`, `nonce`, optional one-time `join_token`, `binary_sha256`, `boot_id`, `uptime_sec`, `last_seq`) |
| `hello_ack` | Hub → Node | Confirms enrollment/auth and returns the hub's authoritative chain head (`last_seq`, `last_hash`) |
| `heartbeat` | Node → Hub | Periodic liveness report carrying `boot_id`, `uptime_sec`, `binary_sha256`, and `last_seq` |
| `event` | Node → Hub | Single hash-chained, Ed25519-signed telemetry or security event |
| `event_ack` | Hub → Node | Confirms durable persistence of `seq` / `hash` on the hub so the node can advance its local spool |
| `node_telemetry` | Node → Hub | Periodic signed snapshot of listening ports, service states, and survival metrics for the Defense Graph and `/metrics` |
| `mayday` | Node → Hub | Highest-priority signed tamper/security alert (e.g., `fanotify` hit on `/etc/vigil`, `/etc/vigil/vigil.env`, or canary path) |
| `command` | Hub → Node | Hub-signed `CommandRequest` executed strictly through the node's typed `ToolRegistry` |
| `command_ack` | Node → Hub | Correlated `CommandResponse` returned to the hub |
| `error` | Either | Protocol, authentication, or integrity validation error (`code`, `message`) |

## Ed25519 Pinning & `event_chain` Hash-Chain

1. **Bootstrap enrollment**: Operator mints a one-time join token via Telegram (`/addnode`) or the Web UI. The node enrolls with `vigil setup --join <hub-url> --token <one-time-token> --hub-fp <hub-ed25519-fp> --tls-fp <hub-ca-tls-fp>`.
2. **Mutual identity**: Nodes pin the hub's Ed25519 public key fingerprint (`hub.pinned_hub_fp`). The hub records the node's public key on enrollment and rejects any subsequent key mismatch.
3. **Chained events**: Every `event` carries a strictly increasing `seq` per `node_id` and hashes the previous event's digest.
4. **Database immutability**: On `solo` (pure-Go SQLite `modernc.org/sqlite` WAL default, opt-in `--db-driver postgres`) and `hub` (PostgreSQL 16 default, opt-in `--db-driver sqlite` for small homelabs `<= ~10` nodes), `event_chain` is protected by append-only database triggers — PostgreSQL `trg_event_chain_append_only` (`BEFORE UPDATE OR DELETE`) + `trg_event_chain_no_truncate` (`BEFORE TRUNCATE`), and SQLite `trg_event_chain_no_update` + `trg_event_chain_no_delete` — raising an error if any process attempts to rewrite, delete, or truncate witness history.
5. **Verification, archival & witness alerts**: Verify a node's full Ed25519 hash chain with `vigil chain verify <node-id>`, export immutable cold-storage slices with `vigil archive-chain <node-id> --through-seq <N> --out <file>`, and authorize planned fleet binary upgrades with `vigil nodes re-pin <node-id> --sha256 <hex>` or bulk `vigil nodes re-pin --all --sha256 <hex>`. Unexpected key drift, `binary_sha256` changes, sequence gaps, or missed heartbeats beyond `hub.heartbeat_timeout_sec` (default `60s`) generate critical incidents on the hub.

> **Trust Boundary (`SelfBinarySHA256`)**: `SelfBinarySHA256` (`internal/hub/crypto.go`, hashing `/proc/self/exe`) is **self-attestation** for detecting accidental binary drift and unprivileged tampering — not TPM/measured-boot/IMA hardware attestation. A host `root` adversary with access to `/var/lib/vigil/keys/node.key` can spoof a previously pinned SHA-256 hash; survival against full `root` compromise relies on remote Hub witness timeouts/triggers, out-of-band Cloud Kill-Switch containment, and off-host immutable log archival. See [SECURITY.md — Explicit Physical Trust Boundaries & Non-Goals](../SECURITY.md#explicit-physical-trust-boundaries--non-goals).

## Dual-Pass AI Engine & Typed Tools

When deterministic rules escalate an event (or an operator runs `/hunt` / `/ask`), `internal/agent/` runs a two-pass loop with mandatory `LoopResult` taint propagation:

1. **Pass 1 (`PhaseSanitize`)**: Secrets are redacted first (`internal/policy/`), closing XML-style delimiters are escaped, and raw evidence is wrapped in `<untrusted_evidence>`. The LLM call runs with `Tools: nil` and emits structured `SanitizedEvidence` JSON.
2. **Pass 2 (Investigation & Guarded Remediation)**: Operates strictly on typed `SanitizedEvidence` JSON with access to **17 read-only tools** and **10 guarded action tools** (**27 typed tools total**, zero arbitrary shell execution) in `internal/tools/`. In Autonomous Sentinel Mode (`internal/app/`), execution is bounded strictly to deterministic collector-fact actions; LLM output never directly authorizes arbitrary actions or unverified targets, and tainted `LoopResult` runs fail closed. Remediation actions record reversible journal entries with 24h Undo and Dead-Man's Switch rollback.

## Cloud Kill-Switch

`internal/cloud/` supports three out-of-band providers configured under `cloud.*` (with secret token via `VIGIL_CLOUD_TOKEN`):

- **`hetzner`** — Apply firewall lock, create snapshot, or power off a Hetzner Cloud server via `instance_id` / `firewall_id`.
- **`proxmox`** — Trigger node/VM containment against a Proxmox API `endpoint`.
- **`webhook`** — Send a signed/authenticated HTTP POST to a custom `webhook_url` with optional `webhook_headers`.

To prevent confused-deputy attacks, the hub **ignores** any node-self-reported `cloud_provider` or `cloud_instance_id`. Hub operators explicitly bind cloud targets to enrolled nodes via `vigil nodes set-cloud <node-id> --provider <hetzner|proxmox|webhook> --instance <id>` (or authenticated `POST /api/nodes/{id}/cloud`), enabling one-tap out-of-band containment in Telegram and Web UI incident cards.
