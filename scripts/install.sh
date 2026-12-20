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
  if [ -n "${EXPECTED}" ] && command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMPDIR}/${TARBALL}" | awk '{print $1}')"
    if [ "${ACTUAL}" != "${EXPECTED}" ]; then
      printf '✕ checksum mismatch for %s\n' "${TARBALL}" >&2
      exit 1
    fi
    printf '✓ checksum verified\n'
  fi
  tar -xzf "${TMPDIR}/${TARBALL}" -C "${TMPDIR}"
  if [ -f "${TMPDIR}/vigil" ]; then
    DOWNLOADED=1
  elif [ -f "${TMPDIR}/vigil-linux-${ARCH}" ]; then
    mv "${TMPDIR}/vigil-linux-${ARCH}" "${TMPDIR}/vigil"
    DOWNLOADED=1
  fi
fi

if [ "${DOWNLOADED}" -eq 0 ]; then
  printf '▲ no prebuilt release found — falling back to source build\n'
  if ! command -v go >/dev/null 2>&1; then
    printf '✕ Go is not installed and no release tarball is available.\n' >&2
    printf '  Install Go 1.26+ or build manually:\n' >&2
    printf '    git clone https://github.com/%s.git && cd vigil && make build\n' "${REPO}" >&2
    exit 1
  fi
  if ! command -v git >/dev/null 2>&1; then
    printf '✕ git is required for source fallback build\n' >&2
    exit 1
  fi
  git clone --depth 1 "https://github.com/${REPO}.git" "${TMPDIR}/src"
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

exec "${BIN_PATH}" setup "$@"
