#!/usr/bin/env bash
set -euo pipefail

CONFIG_FILE="${1:-/etc/kleidi/config.json}"
TOKENS_DIR="${SOFTHSM_TOKENS_DIR:-/var/lib/softhsm/tokens}"

for cmd in jq softhsm2-util pkcs11-tool; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required command: $cmd" >&2
    exit 1
  fi
done

if [[ ! -r "$CONFIG_FILE" ]]; then
  echo "SoftHSM config file not readable: $CONFIG_FILE" >&2
  exit 1
fi

mkdir -p "$TOKENS_DIR"

# Skip initialization cleanly when tokens already exist.
if [[ -n "$(find "$TOKENS_DIR" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
  echo "SoftHSM tokens already initialized in $TOKENS_DIR; skipping."
  exit 0
fi

TOKEN_LABEL="$(jq -er '.tokenLabel' "$CONFIG_FILE")"
PIN="$(jq -er '.pin' "$CONFIG_FILE")"
MODULE_PATH="$(jq -er '.path' "$CONFIG_FILE")"
KEY_LABEL="$(jq -r '.activeKeyLabel // "kleidi-kms-plugin"' "$CONFIG_FILE")"

softhsm2-util --init-token --free --label "$TOKEN_LABEL" --pin "$PIN" --so-pin "$PIN"
pkcs11-tool --module "$MODULE_PATH" --keygen --key-type aes:32 --login --pin "$PIN" --token-label "$TOKEN_LABEL" --label "$KEY_LABEL"
softhsm2-util --show-slots
