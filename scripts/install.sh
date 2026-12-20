#!/bin/sh
set -eu

REPO="Dreamer0iQ/vigil"
INSTALL_DIR="/usr/local/bin"
BIN_PATH="${INSTALL_DIR}/vigil"
RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
SKIP_SETUP=0
NO_RESTART=0
CONFIG_PATH="/etc/vigil/config.yaml"

# Filter installer-only flags (--skip-setup, --no-restart) while preserving remaining args verbatim for vigil setup.
NEXT_IS_CONFIG=0
ARG_COUNT=$#
i=0
while [ "${i}" -lt "${ARG_COUNT}" ]; do
  arg="$1"
  shift
  if [ "${NEXT_IS_CONFIG}" -eq 1 ]; then
    CONFIG_PATH="${arg}"
    NEXT_IS_CONFIG=0
    set -- "$@" "${arg}"
  else
    case "${arg}" in
      --skip-setup)
        SKIP_SETUP=1
        ;;
      --no-restart)
        NO_RESTART=1
        ;;
      --config|-c)
        NEXT_IS_CONFIG=1
        set -- "$@" "${arg}"
        ;;
      --config=*)
        CONFIG_PATH="${arg#--config=}"
        set -- "$@" "${arg}"
        ;;
      -c=*)
        CONFIG_PATH="${arg#-c=}"
        set -- "$@" "${arg}"
        ;;
      *)
        set -- "$@" "${arg}"
        ;;
    esac
  fi
  i=$((i + 1))
done

printf '◎ vigil installer\n'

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

run_priv() {
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    "$@"
  fi
}

config_exists() {
  if [ -f "${CONFIG_PATH}" ]; then
    return 0
  fi
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo test -f "${CONFIG_PATH}" 2>/dev/null
    return $?
  fi
  return 1
}

read_config_value() {
  _key="$1"
  if ! config_exists; then
    return 1
  fi
  _awk_prog='
    $0 ~ "^[[:space:]]*" k "[[:space:]]*:" {
      sub("^[[:space:]]*" k "[[:space:]]*:[[:space:]]*", "")
      sub(/[[:space:]]*#.*/, "")
      gsub(/^["'\'']|["'\'']$/, "")
      gsub(/^[[:space:]]+|[[:space:]]+$/, "")
      print
      exit
    }
  '
  if [ -r "${CONFIG_PATH}" ]; then
    awk -v k="${_key}" "${_awk_prog}" "${CONFIG_PATH}" 2>/dev/null || true
  elif [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo awk -v k="${_key}" "${_awk_prog}" "${CONFIG_PATH}" 2>/dev/null || true
  fi
}

file_sha256() {
  _target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${_target}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${_target}" | awk '{print $1}'
  else
    return 1
  fi
}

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

chmod 0755 "${TMPDIR}/vigil"
if ! "${TMPDIR}/vigil" version >/dev/null 2>&1; then
  printf '✕ staged binary failed self-check (vigil version); aborting install\n' >&2
  exit 1
fi

BACKUP_PATH=""
IS_UPGRADE=0
if [ -f "${BIN_PATH}" ]; then
  IS_UPGRADE=1
  BACKUP_PATH="${TMPDIR}/vigil.prev"
  cp -p "${BIN_PATH}" "${BACKUP_PATH}"
  printf '● backed up existing %s for safe upgrade\n' "${BIN_PATH}"
fi

rollback_binary() {
  if [ -n "${BACKUP_PATH}" ] && [ -f "${BACKUP_PATH}" ]; then
    run_priv install -m 0755 "${BACKUP_PATH}" "${BIN_PATH}"
    printf '▲ rolled back %s to previous binary\n' "${BIN_PATH}" >&2
    return 0
  fi
  return 1
}

run_priv mkdir -p "${INSTALL_DIR}"
run_priv install -m 0755 "${TMPDIR}/vigil" "${BIN_PATH}"

if ! "${BIN_PATH}" version >/dev/null 2>&1; then
  printf '✕ installed %s failed verification (vigil version)\n' "${BIN_PATH}" >&2
  rollback_binary || true
  exit 1
fi

# On upgrade, keep the backup intact until systemctl restart vigil succeeds (if running).
# For remote nodes (role: node), compute the new binary's SHA-256 and display the exact
# hub re-pin command BEFORE restarting vigil.service so planned upgrades never trigger
# false BINARY_SHA256_CHANGED tamper alerts.
if [ "${IS_UPGRADE}" -eq 1 ]; then
  NODE_ROLE="$(read_config_value role || true)"
  NEW_SHA256=""
  REPIN_CMD=""
  if [ "${NODE_ROLE}" = "node" ]; then
    NODE_ID="$(read_config_value node_name || true)"
    if [ -z "${NODE_ID}" ]; then
      NODE_ID="<node-id>"
    fi
    NEW_SHA256="$(file_sha256 "${BIN_PATH}" 2>/dev/null || true)"
    if [ -n "${NEW_SHA256}" ]; then
      REPIN_CMD="vigil nodes re-pin ${NODE_ID} --sha256 ${NEW_SHA256}"
    else
      REPIN_CMD="vigil nodes re-pin ${NODE_ID}"
    fi
    printf '● remote node upgrade detected (config: %s)\n' "${CONFIG_PATH}"
    if [ -n "${NEW_SHA256}" ]; then
      printf '  new binary sha256: %s\n' "${NEW_SHA256}"
    fi
    printf '  run on the hub BEFORE restarting vigil.service:\n'
    printf '    %s\n' "${REPIN_CMD}"
  fi

  if [ "${NO_RESTART}" -eq 1 ]; then
    printf '● skipping vigil.service restart (--no-restart)\n'
    if [ -n "${REPIN_CMD}" ]; then
      printf '  after re-pinning on the hub, run: sudo systemctl restart vigil\n'
    fi
  elif command -v systemctl >/dev/null 2>&1 && run_priv systemctl is-active --quiet vigil 2>/dev/null; then
    DO_RESTART=1
    if [ "${NODE_ROLE}" = "node" ]; then
      if [ -t 0 ]; then
        printf '  Have you run "%s" on the hub? Press Enter to restart vigil (or type "n" to skip restart): ' "${REPIN_CMD}"
        IFS= read -r REPIN_REPLY || REPIN_REPLY="n"
        case "${REPIN_REPLY}" in
          n|N|no|NO) DO_RESTART=0 ;;
        esac
      elif [ -r /dev/tty ]; then
        printf '  Have you run "%s" on the hub? Press Enter to restart vigil (or type "n" to skip restart): ' "${REPIN_CMD}" >/dev/tty
        IFS= read -r REPIN_REPLY </dev/tty || REPIN_REPLY="n"
        case "${REPIN_REPLY}" in
          n|N|no|NO) DO_RESTART=0 ;;
        esac
      else
        printf '▲ non-interactive shell: pass --no-restart for automated fleet rollouts to re-pin before restarting\n' >&2
      fi
    fi

    if [ "${DO_RESTART}" -eq 1 ]; then
      printf '● restarting vigil systemd service to verify upgrade\n'
      if ! run_priv systemctl restart vigil; then
        printf '✕ systemctl restart vigil failed after upgrade; rolling back\n' >&2
        if rollback_binary; then
          run_priv systemctl restart vigil || true
        fi
        exit 1
      fi
      sleep 1
      if ! run_priv systemctl is-active --quiet vigil 2>/dev/null; then
        printf '✕ vigil service did not stay active after upgrade; rolling back\n' >&2
        if rollback_binary; then
          run_priv systemctl restart vigil || true
        fi
        exit 1
      fi
      printf '✓ vigil service restarted cleanly\n'
    else
      printf '● skipped vigil.service restart; run "sudo systemctl restart vigil" after re-pinning on the hub\n'
    fi
  fi
fi

VERSION_OUT="$("${BIN_PATH}" version 2>/dev/null || true)"
printf '✓ installed %s (%s)\n' "${BIN_PATH}" "${VERSION_OUT}"

if [ "${SKIP_SETUP}" -eq 1 ]; then
  printf '● skipping setup (--skip-setup)\n'
  exit 0
fi

if [ "${IS_UPGRADE}" -eq 1 ] && [ "$#" -eq 0 ] && config_exists; then
  printf '● existing config found at %s; skipping setup on upgrade (run "vigil setup" to reconfigure)\n' "${CONFIG_PATH}"
  exit 0
fi

# Run vigil setup as root (via sudo when invoked unprivileged) so /etc/vigil/config.yaml
# and /etc/systemd/system/vigil.service are installed cleanly.
# Do NOT use exec so the EXIT trap always cleans up TMPDIR.
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    printf '● elevating setup via sudo to write config and systemd unit\n'
    if [ ! -t 0 ] && [ -r /dev/tty ]; then
      sudo "${BIN_PATH}" setup "$@" </dev/tty
    else
      sudo "${BIN_PATH}" setup "$@"
    fi
    exit $?
  else
    printf '▲ sudo not found; running setup unprivileged (systemd unit will be skipped)\n' >&2
  fi
fi

if [ ! -t 0 ] && [ -r /dev/tty ]; then
  "${BIN_PATH}" setup "$@" </dev/tty
else
  "${BIN_PATH}" setup "$@"
fi
