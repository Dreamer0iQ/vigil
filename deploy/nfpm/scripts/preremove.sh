#!/bin/sh
set -eu

stop_units() {
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    for unit in "$@"; do
      systemctl stop "${unit}" >/dev/null 2>&1 || true
      systemctl disable "${unit}" >/dev/null 2>&1 || true
    done
  fi
}

case "${1:-}" in
  remove|0)
    stop_units vigil-agent.service vigil-execd.service vigil-hub.service
    ;;
esac
