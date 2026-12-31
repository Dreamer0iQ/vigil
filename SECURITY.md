# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.5.x` | Yes |
| `0.4.x` | Security fixes |
| `< 0.4.0` | No (upgrade to latest) |

## Reporting a Vulnerability

Do **not** open public GitHub issues for security vulnerabilities.

1. Use **GitHub Private Vulnerability Reporting** (`Security` tab → `Report a vulnerability`) on `Dreamer0iQ/vigil`.
2. Include the affected binary/package, reproduction steps, `vigil version` (or `vigil-cli version`) output, and expected vs actual behavior.
3. Redact all hostnames, public IPs, SSH fingerprints, API keys, tokens, and DSNs before submitting.

Maintainers aim to acknowledge valid reports within **72 hours** and coordinate disclosure after a fix is released.

---

## Threat Model — What Vigil Protects Against

**vigil** assumes individual inputs, monitored host user accounts, and LLM responses can fail or turn hostile. Defense is organized into four independent layers (`Perimeter` → `Host Sensor` → `Witness Hub` → `Out-of-Band Cloud Kill-Switch`) protecting against:

- **External network attacks & brute-force**: Automated scanners, SSH brute-force, L7 HTTP floods, and L4 SYN floods detected deterministically (`internal/collector/`) and contained via `UFW` / `nftables` + CrowdSec; fail-closed authentication on Web UI (`VIGIL_WEB_TOKEN` / ephemeral startup token, rate-limited login) and Telegram (`allowed_chat_ids` + optional `allowed_user_ids` fail-closed allowlists); hardened outbound HTTP clients (`internal/netguard/`) blocking proxy env hijacking and credential-leaking redirects.
- **Unprivileged & service-account compromise**: Least-privilege split daemons with distinct system UIDs (`User=vigil-agent` and `User=vigil-hub`, shared read-only group `vigil`, isolated `0700` state directories `/var/lib/vigil-agent` and `/var/lib/vigil-hub`, and root-only `0700` `/var/lib/vigil-execd`), read-only root filesystem, empty capabilities on agent/hub, `fanotify` kernel PID traps (with `inotify` fallback) on canary paths, `/etc/vigil`, `/etc/vigil/hub.env` (`0640 root:vigil-hub`), `/etc/vigil/agent.env` (`0640 root:vigil-agent`), and `/etc/vigil/vigil.env` (`0600 root:root`), plus the `internal/policy/` secret redaction barrier (`[REDACTED:<class>:<hash8>]`) preventing API keys, tokens, PEM private keys, and DSN passwords from leaking into prompts, logs, or exports.
- **Prompt injection via untrusted telemetry, logs, HTTP bodies & advisories**: Dual-pass AI triage (`internal/agent/`) isolates untrusted inputs inside `<untrusted_evidence>` delimiters (with closing-tag escaping) in a **tool-free** Pass 1 (`PhaseSanitize`, `Tools: nil`), propagates mandatory `LoopResult` taint tracking across every untrusted-content tool call (stripping attacker-controlled `cmdline` values prior to truncation), and restricts Pass 2 to **27 typed Go tools** (**17 read-only + 10 guarded action**, zero arbitrary shell execution).
- **Accidental config & binary drift**: Nodes report `boot_id`, `uptime_sec`, and `SelfBinarySHA256` (`/proc/self/exe`) during Ed25519 handshakes and heartbeats so unexpected binary or identity changes raise witness alerts (while planned upgrades are authorized via `vigil nodes re-pin`), config/key files are written atomically as `0600` in `0700` directories, and releases are verified via SHA-256, Sigstore Cosign, and GitHub build provenance attestations.
- **Operator lockout**: Single-source `PolicyGuard` (`internal/policy/`) blocks destructive actions against loopback, active SSH client IPs, recorded owner SSH key fingerprints, Tailscale (`100.64.0.0/10`), active WireGuard / link-local management networks, Hub/Telegram/LLM/Cloud infra targets, PID 1, `systemd`, `sshd`, `vigil`, and the active SSH port; reversible network/service mutations record `0600` rollback snapshots with a **24-hour Undo window** (`vigil undo` / Telegram `/undo`) and a **Dead-Man's Switch** (`security.deadman_minutes`, default `5`) that auto-reverts unconfirmed changes.

---

## Privilege Separation Architecture

Vigil separates privileged host mutation from network-facing control planes and deterministic monitoring:

- **`vigil-execd` (`cmd/vigil-execd/`, `internal/execd/`)**: Minimal privileged helper daemon running as `User=root`, `Group=root` (`UMask=0022` so package upgrades never inherit unprivileged group/umask) with pinned `PATH` and `EnvironmentFile` omitted (so Hub/agent env config can never inject environment variables into `root`). Uses `StateDirectory=vigil-execd` (`/var/lib/vigil-execd`, `0700` root-only, invisible/unwritable to `vigil-agent` and `vigil-hub`), `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_KILL CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID CAP_SETFCAP` (for firewall/iptables-legacy/proc-inspect/service/forensic actions and `apt`/`dnf`/`apk` upgrades), `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6` (`vigil-execd` itself opens zero network sockets and binds zero TCP/UDP listeners; `AF_INET`/`AF_INET6` exist solely for child `apt`/`dnf`/`apk` and `cscli`), `ProtectHome=no`, and `PrivateTmp=no`. Listens exclusively on a `0660` Unix domain socket (`/run/vigil/execd.sock` under `0750 root:vigil-agent`, `--socket-group vigil-agent`) using length-prefixed JSON frames (`<= 256 KiB`), authenticates every request via Linux `SO_PEERCRED` (`--allow-user vigil-agent`), enforces `policy.DecodeStrictLowerArgs` + a single `PolicyGuard.CheckAction` gate on entry before dispatching strictly allowlisted typed actions (plus per-vault quota of 200 files / 16 MiB and 10/min rate-limiting on `save_evidence`), and can host privileged `fanotify` watchers. Contains zero HTTP, Web, Telegram, LLM, Cloud, or Hub-server imports.
- **`vigil-agent` (`cmd/vigil-agent/`)**: Lean unprivileged Linux node sensor running under its own UID (`User=vigil-agent`, `Group=vigil-agent`, `SupplementaryGroups=vigil`, `EnvironmentFile=-/etc/vigil/agent.env`) with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, empty `CapabilityBoundingSet=` / `AmbientCapabilities=`, `StateDirectory=vigil-agent`, and `ReadWritePaths=/var/lib/vigil-agent`. Runs zero-token deterministic collectors, local spooling, and outbound-only WebSocket telemetry, delegating privileged actions to `vigil-execd` over `--execd-socket`. Holds zero DB, LLM, Telegram, Web, or Cloud credentials.
- **`vigil-hub` (`cmd/vigil-hub/`)**: Unprivileged central witness Hub control plane running under its own isolated UID (`User=vigil-hub`, `Group=vigil-hub`, `SupplementaryGroups=vigil`, `EnvironmentFile=-/etc/vigil/hub.env`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, empty `CapabilityBoundingSet=`, `StateDirectory=vigil-hub`, `ReadWritePaths=/var/lib/vigil-hub`). Reads `/etc/vigil` (`0750 root:vigil`) read-only and persists runtime provider/`autonomous_mode` changes to `/var/lib/vigil-hub/hub-state.yaml` (`0600`). Hosts the Web UI, Telegram bot, dual-pass LLM triage engine, Hub WebSocket witness server, append-only `event_chain` ledger (PostgreSQL 16 or SQLite WAL), and Cloud Kill-Switch without requiring `root` privileges or sharing a writable UID/state dir with `vigil-agent`.
- **`vigil-cli` (`cmd/vigil-cli/`)**: Cross-platform (`linux`, `darwin`, `windows`) SSH key-only CLI and Sentinel TUI client with zero collector, store, hub-server, web, telegram, agent, llm, cloud, or `execd` imports. Shipped both in `.deb`/`.rpm` packages and as standalone `vigil-cli-<os>-<arch>.tar.gz`/`.zip` archives with binary-aware self-updates (`vigil-cli upd` targets `vigil-cli` assets rather than monolithic `vigil`).

Deployment packaging modes:
- **`.deb` / `.rpm` packages (`deploy/nfpm/`, `deploy/systemd/`)**: Privilege-separated multi-daemon install (`vigil-execd`, `vigil-agent`, `vigil-hub`, `vigil-cli`) with distinct `vigil-agent` and `vigil-hub` system accounts, shared read-only group `vigil` (`/etc/vigil` `0750 root:vigil`, `/etc/vigil/config.yaml` `0640 root:vigil`), per-service env files (`/etc/vigil/hub.env` `0640 root:vigil-hub`, `/etc/vigil/agent.env` `0640 root:vigil-agent`, legacy `/etc/vigil/vigil.env` `0600 root:root`), and strictly isolated `0700` state directories (`/var/lib/vigil-execd`, `/var/lib/vigil-agent`, `/var/lib/vigil-hub`).
- **`scripts/install.sh`**: Legacy single-binary (`vigil`) installer for `solo`, existing single-binary deployments, and macOS client installs.
- **`Dockerfile` / `docker-compose.yml`**: Hub-only distroless `nonroot` (`UID 65532`) container image for central control-plane deployments.

---

## Explicit Physical Trust Boundaries & Non-Goals

Vigil makes explicit, honest guarantees about what software-only host defense can and cannot enforce:

1. **Root compromise without hardware root-of-trust (TPM / measured boot / IMA)**:
   - `SelfBinarySHA256` (`internal/hub/crypto.go`, hashing `/proc/self/exe`) is **self-attestation** designed to catch accidental binary drift, unprivileged replacement, and naive tampering — **not** hardware-rooted remote attestation.
   - An attacker who already controls host `root` on a machine without TPM/measured-boot/IMA sealing can read `/var/lib/vigil/keys/node.key` (and `vigil` binaries/memory), kill or replace local processes, and sign valid `hello` / `heartbeat` frames spoofing a previously pinned `binary_sha256` hash.
   - Defense after host `root` compromise relies on **external layers** rather than local self-attestation:
     - **Credential isolation**: Compromised `node` sensors contain zero Hub DB, LLM, Telegram, or Cloud credentials.
     - **Remote Witness Hub**: Separate witness host enforcing Ed25519 node identity pinning, monotonic `seq` gap checks, `hub.heartbeat_timeout_sec` Dead-Man heartbeat timeouts, and database-layer append-only `event_chain` triggers (`trg_event_chain_append_only` + `trg_event_chain_no_truncate` on PostgreSQL; `trg_event_chain_no_update` + `trg_event_chain_no_delete` on SQLite).
     - **Out-of-Band Cloud Kill-Switch (`internal/cloud/`)**: Hub-only operator bindings (`vigil nodes set-cloud` — node-self-reported cloud IDs are ignored) capable of Firewall Lock, Snapshot, and Power Off via Hetzner, Proxmox, or signed Webhook independent of the compromised OS.
     - **External immutable log shipping**: Operators requiring forensic survival across `root` compromise should ship logs off-host and export `event_chain` slices (`vigil archive-chain <node-id> --through-seq <N> --out <file>`) to external append-only / WORM storage.

2. **Autonomous mode boundary**:
   - Opt-in Autonomous Sentinel Mode (`internal/app/`) is gated strictly to **deterministic collector-fact actions** (such as collector-confirmed SSH brute-force IP bans, crashed service restarts, allowlisted cache cleanups, collector-confirmed tamper/MAYDAY cloud locks, or non-protected intrusion freezes).
   - LLM output supplies human-readable triage explanations and taint checks (`LoopResult`), and **never** directly authorizes arbitrary actions, LLM-invented targets, LLM-escalated severities, or non-deterministic findings (`threat_hunt`, `vuln_scan`, `persistence`, `cron`, `rootkit`). Any tainted `LoopResult` run or non-deterministic finding stays `open` for explicit operator approval.

3. **Out of scope**:
   - Kernel rootkits, hypervisor/BMC/hardware compromise, and un-shipped local logs destroyed after a `root` compromise on systems lacking hardware root-of-trust.
