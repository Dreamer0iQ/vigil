# Security Policy

## Threat Model (4-Layer Defense)

**vigil** assumes individual components — including a monitored host OS, an LLM provider, or log inputs — can fail or turn hostile. Four independent layers contain blast radius:

1. **Perimeter (`UFW` / `nftables` + CrowdSec)** — Stops opportunistic scans and known bad sources before they reach application sockets.
2. **Outbound Sensor (`vigil-node`)** — Holds zero database credentials, zero LLM API keys, and zero Telegram tokens. Initiates outbound-only WebSocket connections and signs append-only hash-chained events with Ed25519. Watches canary paths, `/etc/vigil`, and `/etc/vigil/vigil.env` with Linux `fanotify` (kernel PID attribution, graceful `inotify` fallback).
3. **Witness Hub (`vigil-hub`)** — Verifies node key identity, binary SHA256 drift, sequence monotonicity, and heartbeat liveness on a separate host backed by PostgreSQL 16 (default for `hub`; pure-Go SQLite WAL is the default for `solo` and opt-in for small homelabs `<= ~10` nodes).
4. **Cloud Kill-Switch (Hetzner / Proxmox / Webhook)** — Out-of-band containment (Firewall Lock, Snapshot, Power Off) that remains effective even after full `root` compromise on a monitored node.

### Out of Scope

An attacker who already owns `root` on a monitored host can kill or tamper with local processes and rewrite local files. `vigil-node` cannot prevent a root adversary locally — instead, it denies them hub/LLM/Telegram secrets, emits `mayday` tamper events while able, and triggers missed-heartbeat / key-drift / seq-gap alerts on the separate witness hub so the operator can invoke Layer 4.

## Cryptographic Integrity & Tamper Resistance

- **Ed25519 Key Pinning** (`internal/hub/`): Hub and node identities use Ed25519 keypairs. During enrollment, nodes pin the hub fingerprint (`hub.pinned_hub_fp`) and prove key possession over a single-use random challenge nonce alongside a one-time join token. Hub commands (`MsgCommand`) are signed by the hub before dispatch.
- **Append-Only Witness Chain** (`internal/store/`): Every node event links to the prior event hash with monotonic `seq`. Immutability is enforced at the database layer via append-only triggers on both PostgreSQL 16 (`trg_event_chain_append_only` `BEFORE UPDATE OR DELETE` + `trg_event_chain_no_truncate` `BEFORE TRUNCATE`) and pure-Go SQLite WAL (`trg_event_chain_no_update` + `trg_event_chain_no_delete`). Operators can cryptographically verify chains via `vigil chain verify <node-id>` and export immutable slices via `vigil archive-chain <node-id> --through-seq <N> --out <file>`.
- **Binary & Boot Drift Detection**: Nodes include `boot_id`, `uptime_sec`, and the running executable's `binary_sha256` on handshake and heartbeats. Unexpected drift raises critical witness alerts; planned upgrades are authorized ahead of restart with `vigil nodes re-pin <node-id> --sha256 <hex>` or bulk `vigil nodes re-pin --all --sha256 <hex>`.

## AI & Tool Safety

- **No Arbitrary Shell Tool** (`internal/tools/`): The AI engine can only invoke **16 typed read-only inspection tools** and **10 guarded, reversible action tools** (**26 typed tools total**). No shell/bash/exec passthrough tool exists.
- **Dual-Pass Prompt-Injection Guard** (`internal/agent/`):
  - **Pass 1 (`PhaseSanitize`)** receives redacted evidence wrapped inside `<untrusted_evidence>` tags (with closing-tag escaping) and runs **strictly tool-free** (`Tools: nil`). It produces structured `SanitizedEvidence` JSON.
  - **Pass 2** operates exclusively on typed `SanitizedEvidence` JSON and read-only tools — malformed Pass 1 output never leaks raw untrusted text into Pass 2.
- **Secret Redaction Barrier** (`internal/policy/`): API keys, bearer tokens, JWTs, PEM private key blocks, database DSN passwords, and high-entropy tokens are scrubbed to `[REDACTED:<class>:<hash8>]` before leaving the host, entering LLM prompts, persisting logs, or exporting incidents.

## Anti-Lockout & Human-in-the-Loop Controls

- **PolicyGuard** (`internal/policy/`): Blocks destructive actions against loopback, active SSH client IPs, Tailscale (`100.64.0.0/10`), link-local / active WireGuard management networks, PID 1, `systemd`, `sshd`, `vigil`, `tailscaled`, and the active SSH port (parsed via `sshd -T`, fallback `/etc/ssh/sshd_config`, default `22`).
- **Owner SSH Key Fingerprint Whitelist**: `vigil setup` records SHA256 fingerprints from `~/.ssh/authorized_keys` and `/root/.ssh/authorized_keys` so legitimate owner logins are separated from suspicious logins.
- **Interactive Auto-Freeze Protection**: Opt-in `security.auto_freeze_enabled` (default `false`) never freezes protected system processes or interactive owner SSH sessions (`pts/*` with `sshd` lineage).
- **Dead-Man's Switch & Undo Journal** (`internal/policy/`): Network and firewall mutations persist `0600` rollback snapshots, expose a 24-hour undo window (`vigil undo <id>` / Telegram `/undo <id>`), and automatically revert after `security.deadman_minutes` (default `5`) unless confirmed.
- **Fail-Closed Control Planes**:
  - Telegram (`internal/telegram/`): Empty `telegram.allowed_chat_ids` denies all chats.
  - Web UI (`internal/web/`): If `web.auth_token` / `VIGIL_WEB_TOKEN` is unset, a random ephemeral token is generated on startup; all API routes except `/api/health`, `/api/login`, and `/api/logout` require authentication.
  - Config, Secrets & Keys: Saved atomically with `0600` permissions inside `0700` directories; store runtime secrets in `/etc/vigil/vigil.env` (`0600`, loaded via systemd `EnvironmentFile=-/etc/vigil/vigil.env` and watched by `fanotify`/`inotify` tamper traps).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.2.x` | Security fixes |
| `< 0.2.0` | No (upgrade to latest) |

## Reporting a Vulnerability

Do **not** open public GitHub issues for security vulnerabilities.

1. Use **GitHub Private Vulnerability Reporting** (`Security` tab → `Report a vulnerability`) on `Dreamer0iQ/vigil`.
2. Include the affected component/package, reproduction steps, `vigil version` output, and expected vs actual behavior.
3. Redact all hostnames, public IPs, SSH fingerprints, tokens, and DSNs before submitting.

Maintainers aim to acknowledge valid reports within **72 hours** and coordinate disclosure after a fix is released.
