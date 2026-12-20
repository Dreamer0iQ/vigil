#!/bin/sh
set -eu

REPO="Dreamer0iQ/vigil"
INSTALL_DIR="/usr/local/bin"
BIN_PATH="${INSTALL_DIR}/vigil"
RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"

printf '▲ vigil installer\n'

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [ "${OS}" != "linux" ]; then
  printf '✕ unsupported OS: %s (vigil targets Linux)\n' "${OS}" >&2
  exit 1
fi

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    printf '✕ unsupported architecture: %s (supported: amd64, arm64)\n' "${RAW_ARCH}" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  printf '✕ curl is required\n' >&2
  exit 1
fi

TMPDIR="$(mktemp -d)"
cleanup() { rm -rf "${TMPDIR}"; }
trap cleanup EXIT INT TERM

TARBALL="vigil-linux-${ARCH}.tar.gz"
DOWNLOADED=0

printf '● checking release binary (%s/%s)\n' "${OS}" "${ARCH}"
if curl -fsSL "${RELEASE_BASE}/${TARBALL}" -o "${TMPDIR}/${TARBALL}" 2>/dev/null \
  && curl -fsSL "${RELEASE_BASE}/checksums.txt" -o "${TMPDIR}/checksums.txt" 2>/dev/null; then
  EXPECTED="$(awk -v f="${TARBALL}" '$2 == f || $2 == "*"f {print $1; exit}' "${TMPDIR}/checksums.txt")"
  if [ -z "${EXPECTED}" ]; then
    printf '✕ checksum entry missing for %s in checksums.txt\n' "${TARBALL}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMPDIR}/${TARBALL}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "${TMPDIR}/${TARBALL}" | awk '{print $1}')"
  else
    printf '✕ cannot verify SHA256 checksum: neither sha256sum nor shasum is available\n' >&2
    exit 1
  fi
  if [ "${ACTUAL}" != "${EXPECTED}" ]; then
    printf '✕ checksum mismatch for %s (expected %s, got %s)\n' "${TARBALL}" "${EXPECTED}" "${ACTUAL}" >&2
    exit 1
  fi
  printf '✓ checksum verified\n'
  tar -xzf "${TMPDIR}/${TARBALL}" -C "${TMPDIR}"
  if [ -f "${TMPDIR}/vigil" ]; then
    DOWNLOADED=1
  elif [ -f "${TMPDIR}/vigil-linux-${ARCH}" ]; then
    mv "${TMPDIR}/vigil-linux-${ARCH}" "${TMPDIR}/vigil"
    DOWNLOADED=1
  fi
fi

if [ "${DOWNLOADED}" -eq 0 ]; then
  printf '▲ prebuilt release not accessible (missing release or private repository) — falling back to source build\n'
  printf '  If %s is private, download the release tarball with an authenticated token (e.g. gh release download)\n' "${REPO}" >&2
  printf '  or build from a local authenticated clone with: make build\n' >&2
  if ! command -v go >/dev/null 2>&1; then
    printf '✕ Go is not installed and no release tarball is available.\n' >&2
    printf '  Install Go 1.26+ or authenticate to clone:\n' >&2
    printf '    git clone https://github.com/%s.git && cd vigil && make build\n' "${REPO}" >&2
    exit 1
  fi
  if ! command -v git >/dev/null 2>&1; then
    printf '✕ git is required for source fallback build\n' >&2
    exit 1
  fi
  if ! git clone --depth 1 "https://github.com/${REPO}.git" "${TMPDIR}/src"; then
    printf '✕ failed to clone https://github.com/%s.git (for private repos, authenticate with gh auth login or SSH and run make build)\n' "${REPO}" >&2
    exit 1
  fi
  (
    cd "${TMPDIR}/src"
    COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
    DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.Version=source -X main.Commit=${COMMIT} -X main.BuildDate=${DATE}" \
      -o "${TMPDIR}/vigil" ./cmd/vigil
  )
  printf '✓ built from source\n'
fi

if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  sudo install -m 0755 "${TMPDIR}/vigil" "${BIN_PATH}"
else
  mkdir -p "${INSTALL_DIR}"
  install -m 0755 "${TMPDIR}/vigil" "${BIN_PATH}"
fi
printf '✓ installed %s\n' "${BIN_PATH}"

if [ ! -t 0 ] && [ -r /dev/tty ]; then
  exec "${BIN_PATH}" setup "$@" </dev/tty
fi
exec "${BIN_PATH}" setup "$@"
