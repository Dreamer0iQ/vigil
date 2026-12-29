#!/bin/sh
set -eu

if ! getent group vigil >/dev/null 2>&1; then
  if command -v groupadd >/dev/null 2>&1; then
    groupadd --system vigil
  elif command -v addgroup >/dev/null 2>&1; then
    addgroup --system vigil
  fi
fi

if ! id -u vigil >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin -g vigil vigil
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --no-create-home --ingroup vigil --shell /usr/sbin/nologin vigil
  fi
fi

if [ ! -d /etc/vigil ]; then
  install -d -m 0750 -o vigil -g vigil /etc/vigil
fi

if [ ! -d /var/lib/vigil ]; then
  install -d -m 0700 -o vigil -g vigil /var/lib/vigil
else
  chown vigil:vigil /var/lib/vigil
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
