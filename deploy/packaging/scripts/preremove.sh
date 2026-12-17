#!/usr/bin/env bash
set -euo pipefail

# Handle both deb ("remove") and rpm (arg "$1" -eq 0) uninstall cases cleanly.
action="${1:-}"
if [[ "$action" == "remove" ]] || [[ "$action" == "0" ]]; then
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop kleidi.service 2>/dev/null || true
    systemctl disable kleidi.service 2>/dev/null || true
  fi
fi
