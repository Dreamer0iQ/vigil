# Contributing to vigil

Thank you for contributing to **vigil**. Keep changes minimal, deterministic, well-tested, and aligned with the repository's security invariants.

## Development Setup

Requirements:

- Go `1.26+`
- PostgreSQL `16` (only needed for integration tests in `internal/store/`; unit tests use an in-memory store)
- Docker / Docker Compose (optional, for running PostgreSQL locally)

```sh
git clone https://github.com/Dreamer0iQ/vigil.git
cd vigil
docker compose up -d postgres
```

## Build & Verify

Run these checks before opening a pull request:

```sh
gofmt -l .
go vet ./...
VIGIL_TEST_POSTGRES_DSN="postgres://vigil:vigil@127.0.0.1:5432/vigil?sslmode=disable" \
  go test -race -count=1 ./...
make build
```

For cross-architecture static builds:

```sh
make build-linux
```

## Security & Architecture Invariants

Every pull request must preserve these invariants:

1. **No arbitrary shell tool** — Never register a generic shell/bash/exec tool in `internal/tools/`. Add strictly typed, bounded tools instead.
2. **Fail-closed guardrails** — Network, process, and service actions must flow through `PolicyGuard` (`internal/policy/`), record an undo journal entry, and honor the Dead-Man's Switch.
3. **Secret redaction before exit** — Evidence leaving the host, entering logs, or reaching the LLM must pass through the redactor (`internal/policy/`).
4. **Dual-pass AI isolation** — Pass 1 (`PhaseSanitize`) must remain strictly tool-free; Pass 2 may only consume structured `SanitizedEvidence`.
5. **Zero external assets in the Web UI** — Files under `internal/web/static/` must stay 100% self-contained (no external CDN fonts, scripts, stylesheets, or tracking pixels).
6. **PostgreSQL only** — Persistent storage for `solo` and `hub` uses `pgx/v5` against PostgreSQL 16; `node` remains stateless and database-free.

## Commit & PR Guidelines

- Follow Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
- Keep PRs focused on a single concern; include unit tests for behavioral changes.
- Update relevant documentation in `README.md` or `docs/` when changing flags, config fields, wire protocol messages, or API routes.
- Do not commit secrets, `.env` files, private keys, or runtime artifacts.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community guidelines.
