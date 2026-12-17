#!/usr/bin/env bash
set -euo pipefail

if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
