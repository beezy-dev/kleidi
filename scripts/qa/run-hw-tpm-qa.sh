#!/usr/bin/env bash
# Non-destructive, zero-reboot Hardware TPM 2.0 QA & benchmark runner (HW-01, HW-02, HW-03).
# Never modifies system packages, /etc/kleidi, /var/lib/kleidi, handle 0x81000001, or PCR 7.
set -euo pipefail

cd "$(dirname "$0")/../.."
REPO_ROOT="$(pwd)"

DEVICE="/dev/tpmrm0"
SRK_HANDLE="0x81000081"
BENCH_ITERS="100"
SKIP_PCR16="false"
REPORT_PATH=""

usage() {
  cat <<'EOF'
Usage: run-hw-tpm-qa.sh [OPTIONS]

Runs non-destructive, zero-reboot Hardware TPM 2.0 validation (HW-01..HW-03):
  - HW-01: Persistent handle inspection + isolated custom srkHandle lifecycle
  - HW-02: Silicon latency benchmarks (Status, Encrypt, Decrypt, Rotate, Cold Unseal, KMSv2 gRPC)
  - HW-03: Debug PCR 16 drift -> hardware Unseal rejection -> offline escrow recovery -> PCR 16 reset

Options:
  --device PATH         TPM 2.0 device or emulator URI (default: /dev/tpmrm0)
  --srk-handle HEX      Unused persistent handle for QA only (default: 0x81000081)
  --bench-iters N       Sequential iterations for Status/Encrypt/Decrypt (default: 100)
  --skip-pcr16          Skip HW-03 PCR 16 test
  --report PATH         Markdown report path (default: docs/qa/qa-hw-tpm-<host>-<sha>.md)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --device)
      DEVICE="${2:-}"
      shift 2
      ;;
    --srk-handle)
      SRK_HANDLE="${2:-}"
      shift 2
      ;;
    --bench-iters)
      BENCH_ITERS="${2:-}"
      shift 2
      ;;
    --skip-pcr16)
      SKIP_PCR16="true"
      shift
      ;;
    --report)
      REPORT_PATH="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Check local character device permissions early when targeting a host /dev/tpm* path.
if [[ "$DEVICE" != *"://"* ]]; then
  if [[ ! -e "$DEVICE" ]]; then
    echo "ERROR: TPM device $DEVICE does not exist on this host." >&2
    exit 1
  fi
  if [[ ! -r "$DEVICE" || ! -w "$DEVICE" ]]; then
    echo "ERROR: Current user ($(id -un)) lacks read/write permissions on $DEVICE:" >&2
    ls -l "$DEVICE" >&2
    echo "" >&2
    echo "Run with sudo OR add your user to the 'tss' group and re-login:" >&2
    echo "  sudo ./scripts/qa/run-hw-tpm-qa.sh" >&2
    echo "  # or: sudo usermod -aG tss $(id -un)" >&2
    exit 1
  fi
fi

find_go_bin() {
  if [[ -n "${SUDO_USER:-}" ]]; then
    local user_go
    user_go="$(sudo -u "$SUDO_USER" bash -lc 'command -v go' 2>/dev/null || true)"
    if [[ -n "$user_go" && -x "$user_go" ]]; then
      echo "$user_go"
      return 0
    fi
  fi
  if command -v go >/dev/null 2>&1; then
    command -v go
    return 0
  fi
  for candidate in /usr/local/go/bin/go /home/linuxbrew/.linuxbrew/bin/go /snap/bin/go; do
    if [[ -x "$candidate" ]]; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

GO_BIN="$(find_go_bin || true)"
if [[ -z "$GO_BIN" ]]; then
  echo "ERROR: 'go' binary not found in PATH or standard locations." >&2
  exit 1
fi

SHORT_HOST="$(hostname -s 2>/dev/null || hostname || echo host)"
if [[ -n "${SUDO_USER:-}" ]]; then
  GIT_SHA="$(sudo -u "$SUDO_USER" git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
else
  GIT_SHA="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi

if [[ -z "$REPORT_PATH" ]]; then
  REPORT_PATH="$REPO_ROOT/docs/qa/qa-hw-tpm-${SHORT_HOST}-${GIT_SHA}.md"
fi

WORKDIR="$(mktemp -d /tmp/kleidi-hw-tpm-qa.XXXXXX)"
cleanup() {
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

BIN="$WORKDIR/hwtpmqa"
echo "==> Building pure-Go hwtpmqa runner with $GO_BIN..."
if [[ -n "${SUDO_USER:-}" ]]; then
  chown "$SUDO_USER" "$WORKDIR"
  sudo -u "$SUDO_USER" env CGO_ENABLED=0 "$GO_BIN" build -o "$BIN" ./scripts/qa/hwtpmqa
else
  CGO_ENABLED=0 "$GO_BIN" build -o "$BIN" ./scripts/qa/hwtpmqa
fi

ARGS=(
  -device="$DEVICE"
  -srk-handle="$SRK_HANDLE"
  -bench-iters="$BENCH_ITERS"
  -report="$REPORT_PATH"
)
if [[ "$SKIP_PCR16" == "true" ]]; then
  ARGS+=(-skip-pcr16)
fi

echo "==> Running Hardware TPM 2.0 QA (zero-reboot, non-destructive) against $DEVICE..."
"$BIN" "${ARGS[@]}"

if [[ -n "${SUDO_USER:-}" && -f "$REPORT_PATH" ]]; then
  chown "${SUDO_USER}:$(id -gn "$SUDO_USER")" "$REPORT_PATH"
fi

echo "==> Hardware TPM 2.0 QA completed cleanly."
