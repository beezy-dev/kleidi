#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="write"
if [[ "${1:-}" == "--check" ]]; then
  MODE="check"
elif [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  echo "Usage: $0 [--check]"
  exit 0
fi

TMP_FILE="$(mktemp)"
trap 'rm -f "$TMP_FILE"' EXIT

go list -deps -json ./cmd/kleidi | python3 -c '
import json, os, sys

raw = sys.stdin.read()
dec = json.JSONDecoder()
idx = 0
n = len(raw)
modules = {}

while idx < n:
    while idx < n and raw[idx].isspace():
        idx += 1
    if idx >= n:
        break
    obj, end = dec.raw_decode(raw, idx)
    idx = end
    mod = obj.get("Module")
    if not mod:
        continue
    path = mod.get("Path", "")
    if not path or path in ("github.com/beezy-dev/kleidi", "github.com/beezy-dev/kleidi/v2"):
        continue
    modules[path] = {
        "path": path,
        "version": mod.get("Version", ""),
        "dir": mod.get("Dir", ""),
    }

def detect_license(mod_dir):
    if not mod_dir or not os.path.isdir(mod_dir):
        return "See upstream repository"
    try:
        entries = sorted(os.listdir(mod_dir))
    except OSError:
        return "See upstream repository"
    candidates = [e for e in entries if e.upper().startswith(("LICENSE", "LICENCE", "COPYING"))]
    for name in candidates:
        p = os.path.join(mod_dir, name)
        if not os.path.isfile(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read(8192)
        except OSError:
            continue
        low = txt.lower()
        if "apache license" in low and "version 2.0" in low:
            return "Apache-2.0"
        if "mozilla public license" in low and "2.0" in low:
            return "MPL-2.0"
        if "permission is hereby granted, free of charge" in low and "mit license" in low or ("permission is hereby granted, free of charge" in low and "the above copyright notice" in low):
            return "MIT"
        if "redistribution and use in source and binary forms" in low:
            if "neither the name of" in low:
                return "BSD-3-Clause"
            return "BSD-2-Clause"
        if "isc license" in low or ("permission to use, copy, modify, and/or distribute this software" in low):
            return "ISC"
    return "See upstream LICENSE"

def read_notice(mod_dir):
    if not mod_dir or not os.path.isdir(mod_dir):
        return ""
    try:
        entries = sorted(os.listdir(mod_dir))
    except OSError:
        return ""
    for name in entries:
        if name.upper().startswith("NOTICE"):
            p = os.path.join(mod_dir, name)
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read().strip()
                    if content:
                        return content
                except OSError:
                    continue
    return ""

lines = []
lines.append("Kleidi")
lines.append("Copyright 2024-2026 The Kleidi Authors (https://github.com/beezy-dev/kleidi)")
lines.append("")
lines.append("This product includes software developed under the Apache License, Version 2.0.")
lines.append("")
lines.append("Portions of Kleidi were originally derived from the Kubernetes KMSv2 mockup example:")
lines.append("  Kubernetes KMS (https://github.com/kubernetes/kms)")
lines.append("  Copyright The Kubernetes Authors — Licensed under the Apache License, Version 2.0.")
lines.append("")
lines.append("================================================================================")
lines.append("Third-Party Go Module Dependencies (compiled into ./cmd/kleidi)")
lines.append("Generated deterministically by scripts/generate-notice.sh")
lines.append("================================================================================")
lines.append("")

upstream_notices = []
for path in sorted(modules):
    m = modules[path]
    lic = detect_license(m["dir"])
    ver = m["version"] or "(unversioned)"
    lines.append(f"- {path} {ver} [{lic}]")
    notice_txt = read_notice(m["dir"])
    if notice_txt:
        upstream_notices.append((path, ver, notice_txt))

if upstream_notices:
    lines.append("")
    lines.append("================================================================================")
    lines.append("Upstream NOTICE Excerpts")
    lines.append("================================================================================")
    for path, ver, notice_txt in upstream_notices:
        lines.append("")
        lines.append(f"--- {path} {ver} ---")
        lines.append(notice_txt)

print("\n".join(lines))
' > "$TMP_FILE"

if [[ "$MODE" == "check" ]]; then
  if [[ ! -f "$ROOT_DIR/NOTICE" ]]; then
    echo "ERROR: NOTICE file is missing. Run ./scripts/generate-notice.sh" >&2
    exit 1
  fi
  if ! diff -u "$ROOT_DIR/NOTICE" "$TMP_FILE"; then
    echo "ERROR: NOTICE file is out of date. Run ./scripts/generate-notice.sh" >&2
    exit 1
  fi
  echo "NOTICE is up to date."
else
  cp "$TMP_FILE" "$ROOT_DIR/NOTICE"
  echo "Generated $ROOT_DIR/NOTICE"
fi
