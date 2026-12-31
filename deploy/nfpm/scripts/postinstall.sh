#!/bin/sh
set -eu

nologin_shell() {
  if [ -x /usr/sbin/nologin ]; then
    printf '%s\n' /usr/sbin/nologin
  elif [ -x /sbin/nologin ]; then
    printf '%s\n' /sbin/nologin
  else
    printf '%s\n' /bin/false
  fi
}

ensure_group() {
  _eg_grp="$1"
  if ! getent group "${_eg_grp}" >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
      groupadd --system "${_eg_grp}"
    elif command -v addgroup >/dev/null 2>&1; then
      addgroup --system "${_eg_grp}" 2>/dev/null || addgroup -S "${_eg_grp}"
    fi
  fi
}

ensure_system_user() {
  _eu_usr="$1"
  _eu_grp="$2"
  _eu_shell="$(nologin_shell)"
  ensure_group "${_eu_grp}"
  if ! id -u "${_eu_usr}" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --no-create-home --shell "${_eu_shell}" -g "${_eu_grp}" "${_eu_usr}"
    elif command -v adduser >/dev/null 2>&1; then
      adduser --system --no-create-home --ingroup "${_eu_grp}" --shell "${_eu_shell}" "${_eu_usr}" 2>/dev/null \
        || adduser -S -H -D -G "${_eu_grp}" -s "${_eu_shell}" "${_eu_usr}"
    fi
  fi
}

add_user_to_group() {
  _au_usr="$1"
  _au_grp="$2"
  if ! id -u "${_au_usr}" >/dev/null 2>&1 || ! getent group "${_au_grp}" >/dev/null 2>&1; then
    return 0
  fi
  if id -nG "${_au_usr}" 2>/dev/null | tr ' ' '\n' | grep -qx "${_au_grp}"; then
    return 0
  fi
  if command -v usermod >/dev/null 2>&1; then
    usermod -aG "${_au_grp}" "${_au_usr}"
  elif command -v gpasswd >/dev/null 2>&1; then
    gpasswd -a "${_au_usr}" "${_au_grp}" >/dev/null
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup "${_au_usr}" "${_au_grp}"
  fi
}

ensure_dir() {
  _ed_dir="$1"
  _ed_mode="$2"
  _ed_owner="$3"
  _ed_group="$4"
  if [ -L "${_ed_dir}" ]; then
    printf 'ERROR: %s must not be a symlink\n' "${_ed_dir}" >&2
    exit 1
  fi
  if [ ! -d "${_ed_dir}" ]; then
    install -d -m "${_ed_mode}" -o "${_ed_owner}" -g "${_ed_group}" "${_ed_dir}"
  else
    chown "${_ed_owner}:${_ed_group}" "${_ed_dir}"
    chmod "${_ed_mode}" "${_ed_dir}"
  fi
}

# Shared read-only group (`vigil`) plus distinct unprivileged UIDs for
# `vigil-agent` and `vigil-hub` (never share one writable UID across services).
ensure_group vigil
ensure_system_user vigil-agent vigil-agent
ensure_system_user vigil-hub vigil-hub
add_user_to_group vigil-agent vigil
add_user_to_group vigil-hub vigil

# Keep legacy `vigil` user ONLY when the monolithic `vigil` binary is installed.
if [ -x /usr/bin/vigil ]; then
  ensure_system_user vigil vigil
fi

ensure_dir /etc/vigil 0750 root vigil
if [ -f /etc/vigil/config.yaml ] && [ ! -L /etc/vigil/config.yaml ]; then
  chown root:vigil /etc/vigil/config.yaml
  chmod 0640 /etc/vigil/config.yaml
fi
if [ -f /etc/vigil/hub.env ] && [ ! -L /etc/vigil/hub.env ]; then
  chown root:vigil-hub /etc/vigil/hub.env
  chmod 0640 /etc/vigil/hub.env
fi
if [ -f /etc/vigil/agent.env ] && [ ! -L /etc/vigil/agent.env ]; then
  chown root:vigil-agent /etc/vigil/agent.env
  chmod 0640 /etc/vigil/agent.env
fi
if [ -f /etc/vigil/vigil.env ] && [ ! -L /etc/vigil/vigil.env ]; then
  chown root:root /etc/vigil/vigil.env
  chmod 0600 /etc/vigil/vigil.env
fi

# Strictly isolated state directories per daemon privilege boundary.
ensure_dir /var/lib/vigil-execd 0700 root root
ensure_dir /var/lib/vigil-agent 0700 vigil-agent vigil-agent
ensure_dir /var/lib/vigil-hub 0700 vigil-hub vigil-hub

if [ -x /usr/bin/vigil ]; then
  ensure_dir /var/lib/vigil 0700 vigil vigil
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
