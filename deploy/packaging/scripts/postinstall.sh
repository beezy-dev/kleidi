#!/usr/bin/env bash
set -euo pipefail

if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /usr/lib/sysusers.d/kleidi.conf || true
else
  if ! getent group tss >/dev/null 2>&1; then
    groupadd --system tss || true
  fi
  if ! getent group kleidi >/dev/null 2>&1; then
    groupadd --system kleidi || true
  fi
  if ! getent passwd kleidi >/dev/null 2>&1; then
    useradd --system --gid kleidi --groups tss --home-dir /var/lib/kleidi --shell /usr/sbin/nologin --comment "Kleidi KMSv2 Daemon" kleidi || true
  fi
fi

if command -v systemd-tmpfiles >/dev/null 2>&1; then
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/kleidi.conf || true
else
  install -d -m 0750 /run/kleidi || true
  install -d -m 0700 /var/lib/kleidi || true
  install -d -m 0750 /etc/kleidi || true
fi

if getent group kleidi >/dev/null 2>&1; then
  chown kleidi:kleidi /var/lib/kleidi /run/kleidi 2>/dev/null || true
  chown root:kleidi /etc/kleidi /etc/kleidi/kleidi.env /etc/kleidi/config.json 2>/dev/null || true
fi

if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
