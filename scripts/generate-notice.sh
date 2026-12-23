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

CGO_ENABLED=1 go list -deps -json ./cmd/kleidi | python3 "$ROOT_DIR/scripts/notice_gen.py" > "$TMP_FILE"

if [[ "$MODE" == "check" ]]; then
  FAILED=0
  if [[ ! -f "$ROOT_DIR/NOTICE" ]]; then
    echo "ERROR: NOTICE file is missing. Run ./scripts/generate-notice.sh" >&2
    FAILED=1
  elif ! diff -u "$ROOT_DIR/NOTICE" "$TMP_FILE"; then
    echo "ERROR: NOTICE file is out of date. Run ./scripts/generate-notice.sh" >&2
    FAILED=1
  fi
  if [[ -d "$ROOT_DIR/site/v2" ]]; then
    if [[ ! -f "$ROOT_DIR/site/v2/NOTICE.txt" ]]; then
      echo "ERROR: site/v2/NOTICE.txt is missing. Run ./scripts/generate-notice.sh" >&2
      FAILED=1
    elif ! diff -u "$ROOT_DIR/site/v2/NOTICE.txt" "$TMP_FILE"; then
      echo "ERROR: site/v2/NOTICE.txt is out of date. Run ./scripts/generate-notice.sh" >&2
      FAILED=1
    fi
  fi
  if [[ "$FAILED" -ne 0 ]]; then
    exit 1
  fi
  echo "NOTICE is up to date."
else
  cp "$TMP_FILE" "$ROOT_DIR/NOTICE"
  echo "Generated $ROOT_DIR/NOTICE"
  if [[ -d "$ROOT_DIR/site/v2" ]]; then
    cp "$TMP_FILE" "$ROOT_DIR/site/v2/NOTICE.txt"
    echo "Synced $ROOT_DIR/site/v2/NOTICE.txt"
  fi
fi
