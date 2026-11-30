#!/bin/sh
# /usr/local/bin/fw-agent: becomes root, loads the API key, then runs the real tool.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    exec sudo "$0" "$@"
  fi
  echo "fw-agent must run as root. Use 'su -' to become root first (sudo is not installed)." >&2
  exit 1
fi
if [ -r /etc/fwagent/env ]; then
  set -a; . /etc/fwagent/env; set +a
fi
exec /opt/fwagent/venv/bin/fw-agent "$@"
