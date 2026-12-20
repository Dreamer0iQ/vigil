## Summary

Briefly describe what this PR changes and why.

## Type of Change

- [ ] `feat` — new feature
- [ ] `fix` — bug fix
- [ ] `refactor` — structural change without behavior change
- [ ] `docs` — documentation / governance / CI
- [ ] `test` — tests only

## Verification

- [ ] `gofmt -l .` produces no output
- [ ] `go vet ./...` passes
- [ ] `go test -race -count=1 ./...` passes (with `VIGIL_TEST_POSTGRES_DSN` when touching `internal/store/`)
- [ ] `make build` succeeds (`CGO_ENABLED=0`)

## Security & Architecture Checklist

- [ ] No arbitrary shell execution tool added to `internal/tools/`
- [ ] New actions route through `PolicyGuard`, secret redaction, and the undo journal
- [ ] Pass 1 AI sanitization remains strictly tool-free
- [ ] No external CDN/URLs added under `internal/web/static/`
- [ ] No secrets, private keys, or live host data committed
- [ ] Docs updated if flags, config schema, API routes, or wire protocol changed
