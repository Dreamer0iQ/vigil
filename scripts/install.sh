#!/bin/sh
set -eu

REPO="Dreamer0iQ/vigil"
INSTALL_DIR="/usr/local/bin"
BIN_PATH="${INSTALL_DIR}/vigil"
VIGIL_VERSION="${VIGIL_VERSION:-}"
VIGIL_COMMIT_SHA="${VIGIL_COMMIT_SHA:-}"
VIGIL_EXPECTED_SHA256="${VIGIL_EXPECTED_SHA256:-}"
RESOLVED_TAG=""
TAG_REGEX=""
RELEASE_BASE=""
SKIP_SETUP=0
NO_RESTART=0
AUTO_RESTART=0
FROM_SOURCE=0
REQUIRE_SIGNATURE="${VIGIL_REQUIRE_SIGNATURE:-0}"
EXPECTED_SHA256_SET=0
CONFIG_PATH="/etc/vigil/config.yaml"
SETUP_ARG_COUNT=0

# Filter installer-only flags (--skip-setup, --no-restart, --auto-restart, --from-source,
# --require-signature, --expected-sha256) while preserving remaining args verbatim for vigil setup.
# Exclude --config/-c from SETUP_ARG_COUNT so upgrades passing --config <path>
# do not accidentally re-run interactive setup while the daemon is live.
NEXT_IS_CONFIG=0
NEXT_IS_SHA256=0
ARG_COUNT=$#
i=0
while [ "${i}" -lt "${ARG_COUNT}" ]; do
  arg="$1"
  shift
  if [ "${NEXT_IS_CONFIG}" -eq 1 ]; then
    CONFIG_PATH="${arg}"
    NEXT_IS_CONFIG=0
    set -- "$@" "${arg}"
  elif [ "${NEXT_IS_SHA256}" -eq 1 ]; then
    VIGIL_EXPECTED_SHA256="${arg}"
    EXPECTED_SHA256_SET=1
    NEXT_IS_SHA256=0
  else
    case "${arg}" in
      --skip-setup)
        SKIP_SETUP=1
        ;;
      --no-restart)
        NO_RESTART=1
        ;;
      --auto-restart)
        AUTO_RESTART=1
        ;;
      --from-source)
        FROM_SOURCE=1
        ;;
      --require-signature)
        REQUIRE_SIGNATURE=1
        ;;
      --expected-sha256)
        NEXT_IS_SHA256=1
        ;;
      --expected-sha256=*)
        VIGIL_EXPECTED_SHA256="${arg#--expected-sha256=}"
        EXPECTED_SHA256_SET=1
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
        SETUP_ARG_COUNT=$((SETUP_ARG_COUNT + 1))
        set -- "$@" "${arg}"
        ;;
    esac
  fi
  i=$((i + 1))
done

if [ "${NEXT_IS_CONFIG}" -eq 1 ]; then
  printf '✕ --config/-c requires a path argument\n' >&2
  exit 1
fi

if [ "${NEXT_IS_SHA256}" -eq 1 ]; then
  printf '✕ --expected-sha256 requires a 64-character hex SHA-256 digest\n' >&2
  exit 1
fi

if [ "${EXPECTED_SHA256_SET}" -eq 1 ] && [ -z "${VIGIL_EXPECTED_SHA256}" ]; then
  printf '✕ --expected-sha256 requires a non-empty 64-character hex SHA-256 digest\n' >&2
  exit 1
fi

if [ "${FROM_SOURCE}" -eq 1 ] && [ "${REQUIRE_SIGNATURE}" = "1" ]; then
  printf '✕ --require-signature cannot be combined with --from-source\n' >&2
  exit 1
fi

if [ "${FROM_SOURCE}" -eq 1 ] && [ -n "${VIGIL_EXPECTED_SHA256}" ]; then
  printf '✕ VIGIL_EXPECTED_SHA256 / --expected-sha256 cannot be combined with --from-source (use VIGIL_COMMIT_SHA instead)\n' >&2
  exit 1
fi

printf '◎ vigil installer\n'

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "${OS}" in
  linux|darwin) ;;
  *)
    printf '✕ unsupported OS: %s (vigil supports Linux and macOS)\n' "${OS}" >&2
    exit 1
    ;;
esac

RAW_ARCH="$(uname -m)"
case "${RAW_ARCH}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    printf '✕ unsupported architecture: %s (supported: amd64, arm64)\n' "${RAW_ARCH}" >&2
    exit 1
    ;;
esac

if [ "${OS}" = "darwin" ]; then
  if [ -n "${VIGIL_INSTALL_DIR:-}" ]; then
    INSTALL_DIR="${VIGIL_INSTALL_DIR}"
  elif [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
  elif [ "$(id -u)" -eq 0 ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
  BIN_PATH="${INSTALL_DIR}/vigil"
elif [ -n "${VIGIL_INSTALL_DIR:-}" ]; then
  INSTALL_DIR="${VIGIL_INSTALL_DIR}"
  BIN_PATH="${INSTALL_DIR}/vigil"
fi

if [ "${FROM_SOURCE}" -eq 0 ] && ! command -v curl >/dev/null 2>&1; then
  printf '✕ curl is required\n' >&2
  exit 1
fi

has_controlling_tty() {
  (exec </dev/tty) 2>/dev/null
}

fetch_https() {
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 "$1" -o "$2"
}

run_priv() {
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    "$@"
  fi
}

dir_writable_or_creatable() {
  _d="$1"
  while [ ! -e "${_d}" ]; do
    _next="$(dirname "${_d}")"
    if [ "${_next}" = "${_d}" ]; then
      return 1
    fi
    _d="${_next}"
  done
  [ -d "${_d}" ] && [ -w "${_d}" ]
}

run_install_cmd() {
  if dir_writable_or_creatable "${INSTALL_DIR}"; then
    "$@"
    return $?
  fi
  run_priv "$@"
}

path_exists() {
  _p="$1"
  if [ -e "${_p}" ]; then
    return 0
  fi
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo test -e "${_p}" 2>/dev/null
    return $?
  fi
  return 1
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

# Detect installed role and node_name WITHOUT opening /etc/vigil/config.yaml from a shell utility
# (awk/grep/cat on /etc/vigil/config.yaml while vigil is running trips fanotify MAYDAY).
# Must be called BEFORE overwriting ${BIN_PATH} so the existing installed binary still matches
# the running daemon's /proc/self/exe identity (exempt from fanotify alerts).
detect_installed_identity() {
  NODE_ROLE=""
  NODE_ID=""
  if [ -x "${BIN_PATH}" ]; then
    _json_out="$(run_priv "${BIN_PATH}" --config "${CONFIG_PATH}" status --json 2>/dev/null || true)"
    if [ -n "${_json_out}" ]; then
      NODE_ROLE="$(printf '%s\n' "${_json_out}" | sed -n 's/.*"role"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
      NODE_ID="$(printf '%s\n' "${_json_out}" | sed -n 's/.*"node_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    fi
    if [ -z "${NODE_ROLE}" ]; then
      _status_out="$(run_priv "${BIN_PATH}" --config "${CONFIG_PATH}" status 2>/dev/null | head -n 3 || true)"
      if [ -n "${_status_out}" ]; then
        NODE_ROLE="$(printf '%s\n' "${_status_out}" | sed -n 's/.*role=\([a-zA-Z0-9_-]*\).*/\1/p' | head -n 1)"
        NODE_ID="$(printf '%s\n' "${_status_out}" | sed -n 's/.*node=\([^[:space:]]*\).*/\1/p' | head -n 1)"
      fi
    fi
  fi
  # Stat-only fallback (test -e never calls open(2), so FAN_OPEN never fires).
  if [ -z "${NODE_ROLE}" ]; then
    if path_exists "/var/lib/vigil/keys/node.key" \
      || path_exists "/var/lib/vigil/keys/hub_tls_fp" \
      || path_exists "/var/lib/vigil/hub_tls_fp" \
      || path_exists "/var/lib/vigil/node_id"; then
      NODE_ROLE="node"
    fi
  fi
  if [ "${NODE_ROLE}" = "node" ] && [ -z "${NODE_ID}" ]; then
    NODE_ID="$(hostname 2>/dev/null || true)"
  fi
}

file_sha256() {
  _target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${_target}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${_target}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
  else
    return 1
  fi
}

STAGED_BIN=""
WORK_DIR="$(mktemp -d)"
cleanup() {
  if [ -n "${STAGED_BIN}" ] && { path_exists "${STAGED_BIN}" || [ -L "${STAGED_BIN}" ]; }; then
    run_install_cmd rm -f "${STAGED_BIN}" 2>/dev/null || true
  fi
  if [ -n "${WORK_DIR}" ] && [ -d "${WORK_DIR}" ]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

is_valid_commit_sha() {
  _sha="$1"
  case "${_sha}" in
    *[!0-9a-fA-F]*|"") return 1 ;;
  esac
  _len="${#_sha}"
  [ "${_len}" -eq 40 ] || [ "${_len}" -eq 64 ]
}

is_valid_sha256() {
  _sha="$1"
  case "${_sha}" in
    *[!0-9a-fA-F]*|"") return 1 ;;
  esac
  [ "${#_sha}" -eq 64 ]
}

is_valid_release_tag() {
  _tag="$1"
  case "${_tag}" in
    ""|*[!0-9A-Za-z.-]*) return 1 ;;
  esac
  printf '%s\n' "${_tag}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
}

escape_regex() {
  printf '%s' "$1" | sed -e 's#[\\.[*$^()+?{}|]#\\&#g' -e 's#]#\\]#g'
}

resolve_latest_tag() {
  _eff="$(curl -fsSIL -o /dev/null -w '%{url_effective}' --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 30 "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  if [ -z "${_eff}" ]; then
    _eff="$(curl -fsSL -o /dev/null -w '%{url_effective}' --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 30 "https://github.com/${REPO}/releases/latest" 2>/dev/null || true)"
  fi
  _tag="${_eff##*/releases/tag/}"
  _tag="${_tag%%[?#]*}"
  if [ "${_tag}" = "${_eff}" ] || ! is_valid_release_tag "${_tag}"; then
    return 1
  fi
  printf '%s\n' "${_tag}"
}

validate_tarball_entries() {
  _archive="$1"
  _list_file="${WORK_DIR}/tar-entries.txt"
  _verbose_file="${WORK_DIR}/tar-entries-verbose.txt"
  if ! tar -tzf "${_archive}" >"${_list_file}" 2>/dev/null; then
    return 1
  fi
  if [ ! -s "${_list_file}" ]; then
    return 1
  fi
  _list_count=0
  while IFS= read -r _entry; do
    _list_count=$((_list_count + 1))
    case "${_entry}" in
      ""|/*|*..*)
        return 1
        ;;
    esac
  done <"${_list_file}"

  # Inspect entry mode strings BEFORE tar -xzf ever runs so symlinks (l),
  # hardlinks (h), devices (c/b), FIFOs (p), and sockets (s) are blocked pre-extract.
  if ! tar -tvzf "${_archive}" >"${_verbose_file}" 2>/dev/null; then
    return 1
  fi
  if [ ! -s "${_verbose_file}" ]; then
    return 1
  fi
  _verbose_count=0
  while IFS= read -r _line; do
    _verbose_count=$((_verbose_count + 1))
    case "${_line}" in
      [-d][r-][w-][xsStT-][r-][w-][xsStT-][r-][w-][xsStT-]*)
        ;;
      *)
        return 1
        ;;
    esac
  done <"${_verbose_file}"

  if [ "${_verbose_count}" -ne "${_list_count}" ]; then
    return 1
  fi
  return 0
}

TARBALL="vigil-${OS}-${ARCH}.tar.gz"

if [ "${FROM_SOURCE}" -eq 1 ]; then
  if ! command -v go >/dev/null 2>&1; then
    printf '✕ Go 1.26+ is required for --from-source builds\n' >&2
    exit 1
  fi
  if ! command -v git >/dev/null 2>&1; then
    printf '✕ git is required for --from-source builds\n' >&2
    exit 1
  fi
  if [ -n "${VIGIL_VERSION}" ] && ! is_valid_release_tag "${VIGIL_VERSION}"; then
    printf '✕ invalid VIGIL_VERSION %s (expected semver release tag like v0.5.3)\n' "${VIGIL_VERSION}" >&2
    exit 1
  fi
  if [ -n "${VIGIL_COMMIT_SHA}" ]; then
    VIGIL_COMMIT_SHA="$(printf '%s' "${VIGIL_COMMIT_SHA}" | tr '[:upper:]' '[:lower:]')"
    if ! is_valid_commit_sha "${VIGIL_COMMIT_SHA}"; then
      printf '✕ invalid VIGIL_COMMIT_SHA %s (expected full 40- or 64-character hex commit SHA)\n' "${VIGIL_COMMIT_SHA}" >&2
      exit 1
    fi
    printf '● fetching %s at immutable commit %s (--from-source)\n' "${REPO}" "${VIGIL_COMMIT_SHA}"
    mkdir -p "${WORK_DIR}/src"
    if ! (
      cd "${WORK_DIR}/src"
      git init -q
      git remote add origin "https://github.com/${REPO}.git"
      git fetch --depth 1 origin "${VIGIL_COMMIT_SHA}"
      git checkout --detach FETCH_HEAD
    ); then
      printf '✕ failed to fetch commit %s from https://github.com/%s.git\n' "${VIGIL_COMMIT_SHA}" "${REPO}" >&2
      exit 1
    fi
    ACTUAL_HEAD="$(git -C "${WORK_DIR}/src" rev-parse HEAD 2>/dev/null || true)"
    if [ "${ACTUAL_HEAD}" != "${VIGIL_COMMIT_SHA}" ]; then
      printf '✕ fetched commit %s does not match requested VIGIL_COMMIT_SHA %s\n' "${ACTUAL_HEAD}" "${VIGIL_COMMIT_SHA}" >&2
      exit 1
    fi
    BUILD_VERSION="${VIGIL_VERSION:-${VIGIL_COMMIT_SHA}}"
  elif [ -n "${VIGIL_VERSION}" ]; then
    printf '● cloning %s at pinned ref %s (--from-source)\n' "${REPO}" "${VIGIL_VERSION}"
    if ! git clone --depth 1 --branch "${VIGIL_VERSION}" "https://github.com/${REPO}.git" "${WORK_DIR}/src"; then
      printf '✕ failed to clone https://github.com/%s.git at ref %s\n' "${REPO}" "${VIGIL_VERSION}" >&2
      exit 1
    fi
    BUILD_VERSION="${VIGIL_VERSION}"
  else
    printf '▲ WARNING: --from-source without VIGIL_COMMIT_SHA or VIGIL_VERSION clones unpinned default branch HEAD; set VIGIL_COMMIT_SHA=<40-hex-sha> or VIGIL_VERSION=vX.Y.Z\n' >&2
    if ! git clone --depth 1 "https://github.com/${REPO}.git" "${WORK_DIR}/src"; then
      printf '✕ failed to clone https://github.com/%s.git (for private repos, authenticate with gh auth login or SSH and run make build)\n' "${REPO}" >&2
      exit 1
    fi
    BUILD_VERSION="source"
  fi
  (
    cd "${WORK_DIR}/src"
    COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
    DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.Version=${BUILD_VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${DATE}" \
      -o "${WORK_DIR}/vigil" ./cmd/vigil
  )
  printf '✓ built from source (%s)\n' "${BUILD_VERSION}"
else
  if [ -n "${VIGIL_EXPECTED_SHA256}" ]; then
    VIGIL_EXPECTED_SHA256="$(printf '%s' "${VIGIL_EXPECTED_SHA256}" | tr '[:upper:]' '[:lower:]')"
    if ! is_valid_sha256 "${VIGIL_EXPECTED_SHA256}"; then
      printf '✕ invalid VIGIL_EXPECTED_SHA256 %s (expected 64-character hex SHA-256 digest)\n' "${VIGIL_EXPECTED_SHA256}" >&2
      exit 1
    fi
  fi

  if [ -n "${VIGIL_VERSION}" ]; then
    if ! is_valid_release_tag "${VIGIL_VERSION}"; then
      printf '✕ invalid VIGIL_VERSION %s (expected semver release tag like v0.5.3)\n' "${VIGIL_VERSION}" >&2
      exit 1
    fi
    RESOLVED_TAG="${VIGIL_VERSION}"
  else
    RESOLVED_TAG="$(resolve_latest_tag || true)"
    if [ -z "${RESOLVED_TAG}" ]; then
      printf '✕ failed to resolve concrete latest release tag from https://github.com/%s/releases/latest; set VIGIL_VERSION=vX.Y.Z\n' "${REPO}" >&2
      exit 1
    fi
  fi
  RELEASE_BASE="https://github.com/${REPO}/releases/download/${RESOLVED_TAG}"
  TAG_REGEX="$(escape_regex "${RESOLVED_TAG}")"

  printf '● downloading release binary (%s/%s, tag %s)\n' "${OS}" "${ARCH}" "${RESOLVED_TAG}"
  if ! fetch_https "${RELEASE_BASE}/${TARBALL}" "${WORK_DIR}/${TARBALL}" 2>/dev/null; then
    printf '✕ failed to download %s from %s\n' "${TARBALL}" "${RELEASE_BASE}" >&2
    printf '  If %s is private or the release asset is unavailable, download it with an authenticated token\n' "${REPO}" >&2
    printf '  (e.g. gh release download) or opt in explicitly to a source build with --from-source\n' >&2
    exit 1
  fi
  ACTUAL="$(file_sha256 "${WORK_DIR}/${TARBALL}" || true)"
  if [ -z "${ACTUAL}" ]; then
    printf '✕ cannot verify SHA256 checksum: neither sha256sum nor shasum is available\n' >&2
    exit 1
  fi

  if [ -n "${VIGIL_EXPECTED_SHA256}" ]; then
    if [ "${ACTUAL}" != "${VIGIL_EXPECTED_SHA256}" ]; then
      printf '✕ pinned SHA-256 mismatch for %s (expected %s, got %s)\n' "${TARBALL}" "${VIGIL_EXPECTED_SHA256}" "${ACTUAL}" >&2
      exit 1
    fi
    printf '✓ verified tarball against operator-pinned SHA-256\n'
  else
    if ! fetch_https "${RELEASE_BASE}/checksums.txt" "${WORK_DIR}/checksums.txt" 2>/dev/null; then
      printf '✕ failed to download checksums.txt from %s; refusing to install unverified binary\n' "${RELEASE_BASE}" >&2
      printf '  Re-run once checksums.txt is reachable, pin VIGIL_EXPECTED_SHA256=<64-hex>, or opt in to --from-source\n' >&2
      exit 1
    fi
    EXPECTED="$(awk -v f="${TARBALL}" '$2 == f || $2 == "*"f {print $1; exit}' "${WORK_DIR}/checksums.txt" | tr '[:upper:]' '[:lower:]')"
    if [ -z "${EXPECTED}" ]; then
      printf '✕ checksum entry missing for %s in checksums.txt\n' "${TARBALL}" >&2
      exit 1
    fi
    if [ "${ACTUAL}" != "${EXPECTED}" ]; then
      printf '✕ checksum mismatch for %s (expected %s, got %s)\n' "${TARBALL}" "${EXPECTED}" "${ACTUAL}" >&2
      exit 1
    fi
    printf '✓ checksum verified\n'
  fi

  if command -v cosign >/dev/null 2>&1; then
    if [ ! -s "${WORK_DIR}/checksums.txt" ]; then
      if ! fetch_https "${RELEASE_BASE}/checksums.txt" "${WORK_DIR}/checksums.txt" 2>/dev/null; then
        printf '✕ failed to download checksums.txt from %s for Cosign verification; refusing to install unverified release\n' "${RELEASE_BASE}" >&2
        exit 1
      fi
      EXPECTED="$(awk -v f="${TARBALL}" '$2 == f || $2 == "*"f {print $1; exit}' "${WORK_DIR}/checksums.txt" | tr '[:upper:]' '[:lower:]')"
      if [ -z "${EXPECTED}" ] || [ "${ACTUAL}" != "${EXPECTED}" ]; then
        printf '✕ checksums.txt entry for %s does not match downloaded tarball; aborting install\n' "${TARBALL}" >&2
        exit 1
      fi
    fi
    BUNDLE_FETCHED=0
    if fetch_https "${RELEASE_BASE}/checksums.txt.bundle" "${WORK_DIR}/checksums.txt.bundle" 2>/dev/null; then
      if [ -s "${WORK_DIR}/checksums.txt.bundle" ]; then
        BUNDLE_FETCHED=1
      else
        rm -f "${WORK_DIR}/checksums.txt.bundle"
      fi
    else
      rm -f "${WORK_DIR}/checksums.txt.bundle"
    fi
    if [ "${BUNDLE_FETCHED}" -ne 1 ] || [ ! -s "${WORK_DIR}/checksums.txt.bundle" ]; then
      printf '✕ failed to download checksums.txt.bundle from %s; refusing to install unverified release\n' "${RELEASE_BASE}" >&2
      exit 1
    fi
    REPO_REGEX="$(escape_regex "${REPO}")"
    if ! cosign verify-blob \
      --bundle "${WORK_DIR}/checksums.txt.bundle" \
      --certificate-identity-regexp "^https://github\\.com/${REPO_REGEX}/\\.github/workflows/release\\.yml@refs/tags/${TAG_REGEX}$" \
      --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
      "${WORK_DIR}/checksums.txt" >"${WORK_DIR}/verify.log" 2>&1; then
      printf '✕ Sigstore Cosign signature verification failed for checksums.txt; aborting install\n' >&2
      if [ -s "${WORK_DIR}/verify.log" ]; then
        cat "${WORK_DIR}/verify.log" >&2 || true
      fi
      exit 1
    fi
    printf '✓ verified Sigstore Cosign signature for checksums.txt (tag %s)\n' "${RESOLVED_TAG}"
  elif command -v gh >/dev/null 2>&1 && gh attestation verify --help >/dev/null 2>&1; then
    if ! gh attestation verify "${WORK_DIR}/${TARBALL}" \
      --repo "${REPO}" \
      --signer-workflow "${REPO}/.github/workflows/release.yml" \
      --source-ref "refs/tags/${RESOLVED_TAG}" \
      >"${WORK_DIR}/verify.log" 2>&1; then
      printf '✕ GitHub build provenance attestation verification failed for %s; aborting install\n' "${TARBALL}" >&2
      if [ -s "${WORK_DIR}/verify.log" ]; then
        cat "${WORK_DIR}/verify.log" >&2 || true
      fi
      exit 1
    fi
    printf '✓ verified GitHub build provenance attestation (tag %s)\n' "${RESOLVED_TAG}"
  elif [ "${REQUIRE_SIGNATURE}" = "1" ]; then
    printf '✕ --require-signature specified, but neither cosign nor gh (with attestation support) is installed\n' >&2
    exit 1
  elif [ -n "${VIGIL_EXPECTED_SHA256}" ]; then
    :
  else
    printf '▲ WARNING: cryptographic signature verification was skipped because neither cosign nor gh is installed.\n' >&2
    printf '  Only checksums.txt SHA-256 over HTTPS was checked (release signatures were NOT verified).\n' >&2
    printf '  Recommend installing cosign or gh and passing --require-signature, or pinning VIGIL_EXPECTED_SHA256=<hex>.\n' >&2
  fi

  if ! validate_tarball_entries "${WORK_DIR}/${TARBALL}"; then
    printf '✕ refusing to extract %s: unsafe or unreadable archive entry\n' "${TARBALL}" >&2
    exit 1
  fi
  tar -xzf "${WORK_DIR}/${TARBALL}" -C "${WORK_DIR}"
  if [ -L "${WORK_DIR}/vigil" ] || [ -L "${WORK_DIR}/vigil-${OS}-${ARCH}" ]; then
    printf '✕ refusing to install symlinked binary from %s; aborting\n' "${TARBALL}" >&2
    exit 1
  fi
  if [ -f "${WORK_DIR}/vigil" ]; then
    :
  elif [ -f "${WORK_DIR}/vigil-${OS}-${ARCH}" ]; then
    mv "${WORK_DIR}/vigil-${OS}-${ARCH}" "${WORK_DIR}/vigil"
  else
    printf '✕ unexpected release archive layout for %s (missing vigil binary); aborting\n' "${TARBALL}" >&2
    exit 1
  fi
fi

if [ ! -f "${WORK_DIR}/vigil" ] || [ -L "${WORK_DIR}/vigil" ]; then
  printf '✕ refusing to install missing or symlinked binary (%s/vigil)\n' "${WORK_DIR}" >&2
  exit 1
fi

BACKUP_PATH=""
IS_UPGRADE=0
NODE_ROLE=""
NODE_ID=""
if [ -f "${BIN_PATH}" ]; then
  IS_UPGRADE=1
  if [ "${OS}" = "linux" ]; then
    detect_installed_identity
  fi
  BACKUP_PATH="${WORK_DIR}/vigil.prev"
  cp -p "${BIN_PATH}" "${BACKUP_PATH}"
  printf '● backed up existing %s for safe upgrade\n' "${BIN_PATH}"
fi

rollback_binary() {
  if [ -n "${BACKUP_PATH}" ] && [ -f "${BACKUP_PATH}" ]; then
    run_install_cmd install -m 0755 "${BACKUP_PATH}" "${BIN_PATH}"
    printf '▲ rolled back %s to previous binary\n' "${BIN_PATH}" >&2
    return 0
  fi
  return 1
}

# Stage inside ${INSTALL_DIR} (never execute from /tmp, which may be mounted noexec)
# and self-test before atomically moving into place.
run_install_cmd mkdir -p "${INSTALL_DIR}"
STAGED_BIN="$(run_install_cmd mktemp "${INSTALL_DIR}/.vigil.new.XXXXXX")"
if [ -z "${STAGED_BIN}" ] || run_install_cmd test -L "${STAGED_BIN}" || ! run_install_cmd test -f "${STAGED_BIN}"; then
  printf '✕ failed to create staging binary in %s\n' "${INSTALL_DIR}" >&2
  exit 1
fi
run_install_cmd cp "${WORK_DIR}/vigil" "${STAGED_BIN}"
run_install_cmd chmod 0755 "${STAGED_BIN}"

if ! VERSION_CHECK="$("${STAGED_BIN}" version 2>/dev/null)"; then
  printf '✕ staged binary failed self-check (vigil version); aborting install\n' >&2
  exit 1
fi
if [ "${FROM_SOURCE}" -eq 0 ] && [ -n "${RESOLVED_TAG}" ]; then
  if ! printf '%s\n' "${VERSION_CHECK}" | grep -Eq "(^|[[:space:]])${TAG_REGEX}([[:space:]]|\$)"; then
    printf '✕ staged binary version (%s) does not match expected release tag %s; aborting install\n' "${VERSION_CHECK}" "${RESOLVED_TAG}" >&2
    exit 1
  fi
fi

run_install_cmd mv -f "${STAGED_BIN}" "${BIN_PATH}"
STAGED_BIN=""

if ! "${BIN_PATH}" version >/dev/null 2>&1; then
  printf '✕ installed %s failed verification (vigil version)\n' "${BIN_PATH}" >&2
  rollback_binary || true
  exit 1
fi

if [ "${OS}" = "darwin" ]; then
  VERSION_OUT="$("${BIN_PATH}" version 2>/dev/null || true)"
  printf '✓ installed %s (%s)\n' "${BIN_PATH}" "${VERSION_OUT}"
  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      printf '▲ %s is not in your PATH; add it with:\n' "${INSTALL_DIR}"
      # shellcheck disable=SC2016
      printf '  export PATH="%s:$PATH"\n' "${INSTALL_DIR}"
      ;;
  esac
  printf '● macOS client installed (no daemon or systemd unit required)\n'
  printf "  Run 'vigil connect' to connect to your Linux Hub over SSH key\n"
  exit 0
fi

# On upgrade, keep the backup intact until systemctl restart vigil succeeds (if running).
# For remote nodes (role: node), compute the new binary's SHA-256 and display the exact
# hub re-pin command BEFORE restarting vigil.service so planned upgrades never trigger
# false BINARY_SHA256_CHANGED tamper alerts.
if [ "${IS_UPGRADE}" -eq 1 ]; then
  NEW_SHA256=""
  REPIN_CMD=""
  if [ "${NODE_ROLE}" = "node" ]; then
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
      if [ "${AUTO_RESTART}" -eq 1 ]; then
        printf '● auto-restarting remote node (--auto-restart)\n'
      elif [ -t 0 ]; then
        printf '  Have you run "%s" on the hub? Press Enter to restart vigil (or type "n" to skip restart): ' "${REPIN_CMD}"
        IFS= read -r REPIN_REPLY || REPIN_REPLY="n"
        case "${REPIN_REPLY}" in
          n|N|no|NO) DO_RESTART=0 ;;
        esac
      elif has_controlling_tty; then
        printf '  Have you run "%s" on the hub? Press Enter to restart vigil (or type "n" to skip restart): ' "${REPIN_CMD}" >/dev/tty
        IFS= read -r REPIN_REPLY </dev/tty || REPIN_REPLY="n"
        case "${REPIN_REPLY}" in
          n|N|no|NO) DO_RESTART=0 ;;
        esac
      else
        DO_RESTART=0
        printf '▲ non-interactive node upgrade: skipping restart until re-pinned on the hub\n' >&2
        printf '  1) Run on the hub:    %s\n' "${REPIN_CMD}" >&2
        printf '  2) Run on this node:  sudo systemctl restart vigil\n' >&2
        printf '  (pass --auto-restart only in pipelines that have already re-pinned the new SHA-256)\n' >&2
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

if [ "${IS_UPGRADE}" -eq 1 ] && [ "${SETUP_ARG_COUNT}" -eq 0 ] && config_exists; then
  printf '● existing config found at %s; skipping setup on upgrade (run "vigil setup" to reconfigure)\n' "${CONFIG_PATH}"
  exit 0
fi

# Run vigil setup as root (via sudo when invoked unprivileged) so /etc/vigil/config.yaml
# and /etc/systemd/system/vigil.service are installed cleanly.
# Do NOT use exec so the EXIT trap always cleans up WORK_DIR.
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    printf '● elevating setup via sudo to write config and systemd unit\n'
    if [ ! -t 0 ] && has_controlling_tty; then
      # /dev/tty is intentionally opened by the caller shell for interactive setup
      # shellcheck disable=SC2024
      sudo "${BIN_PATH}" setup "$@" </dev/tty
    else
      sudo "${BIN_PATH}" setup "$@"
    fi
    exit $?
  else
    printf '▲ sudo not found; running setup unprivileged (systemd unit will be skipped)\n' >&2
  fi
fi

if [ ! -t 0 ] && has_controlling_tty; then
  "${BIN_PATH}" setup "$@" </dev/tty
else
  "${BIN_PATH}" setup "$@"
fi
