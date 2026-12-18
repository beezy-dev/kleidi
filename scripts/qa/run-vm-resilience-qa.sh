#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

HOST=""
SSH_USER="root"
SSH_KEY=""
PKG_PATH=""
KMSCLIENT_PATH=""
DO_REBOOT=false
REPORT_PATH=""

usage() {
  cat <<'EOF'
Usage: run-vm-resilience-qa.sh --host <ip-or-host> [options]

Repeatable single-VM resilience, backup/restore, fault-injection, and DR QA runner
for Kleidi (.deb and .rpm) over keyless SSH + passwordless sudo.

Options:
  --host <ip>         Target VM IP or hostname (required)
  --user <user>       SSH username with passwordless sudo (default: root)
  --ssh-key <path>    Optional SSH private key path
  --pkg <path>        Path to .deb or .rpm package (auto-detected from dist/ if omitted)
  --kmsclient <path>  Path to kmsclient binary (auto-built if omitted)
  --reboot            Include RES-11 (full VM reboot persistence check)
  --report <path>     Markdown QA report output path
  -h, --help          Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:-}"; shift 2 ;;
    --user) SSH_USER="${2:-}"; shift 2 ;;
    --ssh-key) SSH_KEY="${2:-}"; shift 2 ;;
    --pkg) PKG_PATH="${2:-}"; shift 2 ;;
    --kmsclient) KMSCLIENT_PATH="${2:-}"; shift 2 ;;
    --reboot) DO_REBOOT=true; shift ;;
    --report) REPORT_PATH="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$HOST" ]; then
  echo "ERROR: --host is required" >&2
  usage
  exit 2
fi

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)
if [ -n "$SSH_KEY" ]; then
  SSH_OPTS+=(-i "$SSH_KEY")
fi

rssh() {
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${HOST}" "$@"
}

rscp() {
  scp "${SSH_OPTS[@]}" "$@"
}

RESULTS_ROWS=()
PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

record_result() {
  local id="$1"
  local title="$2"
  local status="$3"
  local details="$4"
  details="${details//$'\n'/ }"
  details="${details//|//}"
  RESULTS_ROWS+=("| \`${id}\` | ${title} | **${status}** | ${details} |")
  case "$status" in
    PASS) PASS_COUNT=$((PASS_COUNT + 1)); echo "[PASS] ${id}: ${title} — ${details}" ;;
    FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)); echo "[FAIL] ${id}: ${title} — ${details}" >&2 ;;
    SKIP) SKIP_COUNT=$((SKIP_COUNT + 1)); echo "[SKIP] ${id}: ${title} — ${details}" ;;
  esac
}

echo "==> Inspecting target VM ${SSH_USER}@${HOST}"
ENV_INFO="$(rssh '
  set -e
  sudo -n true
  . /etc/os-release
  UNAME_M="$(uname -m)"
  if [ "$UNAME_M" = "x86_64" ]; then GOARCH=amd64
  elif [ "$UNAME_M" = "aarch64" ]; then GOARCH=arm64
  else GOARCH="$UNAME_M"; fi

  PKG_MGR="unknown"
  if command -v dpkg >/dev/null 2>&1 && [ -f /etc/debian_version ]; then
    PKG_MGR="deb"
  elif command -v rpm >/dev/null 2>&1; then
    PKG_MGR="rpm"
  fi

  MAC_ENGINE="none"
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || echo Disabled)" != "Disabled" ]; then
    MAC_ENGINE="selinux:$(getenforce)"
  elif [ -d /sys/kernel/security/apparmor ]; then
    MAC_ENGINE="apparmor"
  fi

  echo "OS_ID=${ID}"
  echo "OS_NAME=${PRETTY_NAME}"
  echo "KERNEL=$(uname -r)"
  echo "ARCH=${GOARCH}"
  echo "PKG_MGR=${PKG_MGR}"
  echo "MAC_ENGINE=${MAC_ENGINE}"
  echo "TPM_DEV=$(ls -la /dev/tpmrm0 2>/dev/null | tr -s " " || echo missing)"
  echo "TSS_GID=$(getent group tss | cut -d: -f3 || echo missing)"
')"

OS_ID="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="OS_ID"{print $2}')"
OS_NAME="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="OS_NAME"{print $2}')"
KERNEL="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="KERNEL"{print $2}')"
VM_ARCH="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="ARCH"{print $2}')"
PKG_MGR="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="PKG_MGR"{print $2}')"
MAC_ENGINE="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="MAC_ENGINE"{print $2}')"
TPM_DEV="$(printf '%s\n' "$ENV_INFO" | awk -F= '$1=="TPM_DEV"{print $2}')"

if [ "$PKG_MGR" != "deb" ] && [ "$PKG_MGR" != "rpm" ]; then
  echo "ERROR: unsupported package manager on target (${PKG_MGR})" >&2
  exit 1
fi
if printf '%s' "$TPM_DEV" | grep -q "missing"; then
  echo "ERROR: /dev/tpmrm0 not found on ${HOST}" >&2
  exit 1
fi

SHORT_SHA="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo 'nogit')"
if [ -z "$REPORT_PATH" ]; then
  REPORT_PATH="${ROOT_DIR}/docs/qa/qa-vm-${OS_ID}-${SHORT_SHA}.md"
fi

if [ -z "$PKG_PATH" ]; then
  PKG_PATH="$(ls -t "${ROOT_DIR}"/dist/kleidi_*_linux_"${VM_ARCH}"."${PKG_MGR}" 2>/dev/null | head -n 1 || true)"
  if [ -z "$PKG_PATH" ]; then
    echo "==> Building packages via scripts/build-packages.sh"
    "${ROOT_DIR}/scripts/build-packages.sh"
    PKG_PATH="$(ls -t "${ROOT_DIR}"/dist/kleidi_*_linux_"${VM_ARCH}"."${PKG_MGR}" 2>/dev/null | head -n 1 || true)"
  fi
fi
if [ ! -f "$PKG_PATH" ]; then
  echo "ERROR: package file not found: ${PKG_PATH}" >&2
  exit 1
fi

TMP_LOCAL="$(mktemp -d)"
trap 'rm -rf "$TMP_LOCAL"' EXIT

if [ -z "$KMSCLIENT_PATH" ]; then
  KMSCLIENT_PATH="${TMP_LOCAL}/kmsclient-${VM_ARCH}"
  echo "==> Building kmsclient for linux/${VM_ARCH}"
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 GOOS=linux GOARCH="${VM_ARCH}" go build -trimpath -o "${KMSCLIENT_PATH}" ./scripts/qa/kmsclient)
fi
if [ ! -f "$KMSCLIENT_PATH" ]; then
  echo "ERROR: kmsclient binary not found: ${KMSCLIENT_PATH}" >&2
  exit 1
fi

PKG_BASE="$(basename "$PKG_PATH")"
echo "==> Uploading ${PKG_BASE} and kmsclient to ${HOST}:/var/tmp/"
rscp "${PKG_PATH}" "${KMSCLIENT_PATH}" "${SSH_USER}@${HOST}:/var/tmp/" >/dev/null
REMOTE_KMSCLIENT="/var/tmp/$(basename "$KMSCLIENT_PATH")"
REMOTE_PKG="/var/tmp/${PKG_BASE}"

# Ensure Kleidi is installed, configured for TPM2 + mode=both + metrics, and active.
echo "==> Ensuring baseline kleidi.service installation and TPM2 config on ${HOST}"
rssh "
  set -e
  chmod +x '${REMOTE_KMSCLIENT}'
  if ! command -v kleidi-kms-plugin >/dev/null 2>&1; then
    if [ '${PKG_MGR}' = 'deb' ]; then
      sudo DEBIAN_FRONTEND=noninteractive dpkg -i '${REMOTE_PKG}'
    else
      if command -v dnf >/dev/null 2>&1; then sudo dnf install -y '${REMOTE_PKG}'; else sudo rpm -Uvh '${REMOTE_PKG}'; fi
    fi
  fi
  if ! sudo test -f /etc/kleidi/config.json || ! sudo grep -q '/dev/tpmrm0' /etc/kleidi/config.json; then
    cat <<'CFG' | sudo tee /etc/kleidi/config.json >/dev/null
{
  \"device\": \"/dev/tpmrm0\",
  \"keyDir\": \"/var/lib/kleidi/tpm2/keys\",
  \"srkHandle\": \"0x81000001\",
  \"authValueEnv\": \"KLEIDI_TPM_AUTH\",
  \"pcrPolicy\": {
    \"enabled\": false
  },
  \"autoInit\": true
}
CFG
    sudo chown root:kleidi /etc/kleidi/config.json
    sudo chmod 0640 /etc/kleidi/config.json
  fi
  if ! sudo test -f /etc/kleidi/kleidi.env \
    || ! sudo grep -q '^KLEIDI_PROVIDER=tpm2' /etc/kleidi/kleidi.env \
    || ! sudo grep -q '^KLEIDI_EXTRA_ARGS=.*-mode=both.*-metrics-addr=' /etc/kleidi/kleidi.env \
    || ! sudo grep -q '^KLEIDI_TPM_AUTH=' /etc/kleidi/kleidi.env; then
    cat <<'ENVF' | sudo tee /etc/kleidi/kleidi.env >/dev/null
KLEIDI_PROVIDER=tpm2
KLEIDI_CONFIGFILE=/etc/kleidi/config.json
KLEIDI_LISTEN=unix:///run/kleidi/kleidi-kms-plugin.socket
KLEIDI_SOCKET_MODE=0660
KLEIDI_EXTRA_ARGS=-mode=both -metrics-addr=127.0.0.1:19090
KLEIDI_TPM_AUTH=kleidi-vm-qa-auth-2026
ENVF
    sudo chown root:kleidi /etc/kleidi/kleidi.env
    sudo chmod 0640 /etc/kleidi/kleidi.env
    sudo systemctl reset-failed kleidi.service >/dev/null 2>&1 || true
    sudo systemctl enable --now kleidi.service
    sudo systemctl restart kleidi.service
  else
    # Avoid Cockpit (:9090 on RHEL/Fedora Server) if kleidi is stopped and :9090 is already bound.
    if ! sudo systemctl is-active --quiet kleidi.service \
       && sudo grep -q '^KLEIDI_EXTRA_ARGS=.*-metrics-addr=127\.0\.0\.1:9090' /etc/kleidi/kleidi.env \
       && ss -lnt | grep -q ':9090 '; then
      sudo sed -i 's|-metrics-addr=127\.0\.0\.1:9090|-metrics-addr=127.0.0.1:19090|' /etc/kleidi/kleidi.env
    fi
    sudo systemctl reset-failed kleidi.service >/dev/null 2>&1 || true
    sudo systemctl enable --now kleidi.service
  fi
"

# Read configured socket & auth env from VM for consistent helper invocation
VM_CFG="$(rssh '
  set -e
  LISTEN_VAL="$(sudo awk -F= '\''/^KLEIDI_LISTEN=/{print $2}'\'' /etc/kleidi/kleidi.env | tail -n 1)"
  SOCK_VAL="${LISTEN_VAL#unix://}"
  EXTRA_VAL="$(sudo awk -F= '\''/^KLEIDI_EXTRA_ARGS=/{sub(/^KLEIDI_EXTRA_ARGS=/, ""); print}'\'' /etc/kleidi/kleidi.env | tail -n 1)"
  METRICS_VAL="$(printf "%s\n" "$EXTRA_VAL" | sed -n "s/.*-metrics-addr=\([^ ]*\).*/\1/p")"
  CFG_VAL="$(sudo awk -F= '\''/^KLEIDI_CONFIGFILE=/{print $2}'\'' /etc/kleidi/kleidi.env | tail -n 1)"
  KEYDIR_VAL="$(sudo python3 -c "import json; print(json.load(open(\"${CFG_VAL:-/etc/kleidi/config.json}\")).get(\"keyDir\",\"/var/lib/kleidi/tpm2/keys\"))")"
  PKG_VER="$(dpkg-query -W -f="\${Version}" kleidi 2>/dev/null || rpm -q --qf "%{VERSION}-%{RELEASE}" kleidi 2>/dev/null || echo unknown)"
  echo "SOCK_PATH=${SOCK_VAL:-/run/kleidi/kleidi-kms-plugin.socket}"
  echo "METRICS_ADDR=${METRICS_VAL:-127.0.0.1:19090}"
  echo "CFG_PATH=${CFG_VAL:-/etc/kleidi/config.json}"
  echo "KEYDIR=${KEYDIR_VAL}"
  echo "PKG_VER=${PKG_VER}"
')"
SOCK_PATH="$(printf '%s\n' "$VM_CFG" | awk -F= '$1=="SOCK_PATH"{print $2}')"
METRICS_ADDR="$(printf '%s\n' "$VM_CFG" | awk -F= '$1=="METRICS_ADDR"{print $2}')"
CFG_PATH="$(printf '%s\n' "$VM_CFG" | awk -F= '$1=="CFG_PATH"{print $2}')"
KEYDIR="$(printf '%s\n' "$VM_CFG" | awk -F= '$1=="KEYDIR"{print $2}')"
PKG_VER="$(printf '%s\n' "$VM_CFG" | awk -F= '$1=="PKG_VER"{print $2}')"

BASE_PLAIN="/var/tmp/kleidi-res-base.txt"
BASE_ENV="/var/tmp/kleidi-res-base.enc"
ROT_PLAIN="/var/tmp/kleidi-res-rot.txt"
ROT_ENV="/var/tmp/kleidi-res-rot.enc"
ESCROW_FILE="/var/tmp/kleidi-res-escrow.json"

# RES-01: Baseline Health, KMSv2 Contract, CLI & Metrics
if OUT="$(rssh "
  set -e
  sudo systemctl is-active --quiet kleidi.service
  test \"\$(curl -fsS http://${METRICS_ADDR}/healthz)\" = 'ok'
  sudo '${REMOTE_KMSCLIENT}' -socket='${SOCK_PATH}' -mode=full >/dev/null
  printf 'kleidi-resilience-baseline-secret-%s\n' '${SHORT_SHA}' > '${BASE_PLAIN}'
  sudo /usr/bin/kleidi-kms-plugin status -socket='${SOCK_PATH}'
  sudo /usr/bin/kleidi-kms-plugin encrypt -socket='${SOCK_PATH}' -in '${BASE_PLAIN}' -out '${BASE_ENV}'
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-base.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-base.dec
  curl -fsS http://${METRICS_ADDR}/metrics | grep -q 'kleidi_kms_provider_healthy{provider=\"tpm2\"} 1'
")"; then
  ACTIVE_KID="$(printf '%s\n' "$OUT" | awk -F'key_id=' 'NF>1{print $2}' | head -n 1)"
  record_result "RES-01" "Baseline Health, KMSv2 Contract & Metrics" "PASS" "Active key \`${ACTIVE_KID}\`, KMSv2 full contract, CLI roundtrip, and Prometheus metrics healthy"
else
  record_result "RES-01" "Baseline Health, KMSv2 Contract & Metrics" "FAIL" "Baseline health or KMSv2 contract failed"
fi

# RES-02: Deleted Unix Socket Watchdog Auto-Recovery
if OUT="$(rssh "
  set -e
  OLD_PID=\$(systemctl show -p MainPID --value kleidi.service)
  sudo rm -f '${SOCK_PATH}'
  NEW_PID=\$OLD_PID
  RECOVERED=false
  for _ in \$(seq 1 35); do
    sleep 1
    CUR_PID=\$(systemctl show -p MainPID --value kleidi.service)
    if [ \"\$CUR_PID\" != \"0\" ] && [ \"\$CUR_PID\" != \"\$OLD_PID\" ] && sudo test -S '${SOCK_PATH}' && curl -fsS http://${METRICS_ADDR}/healthz >/dev/null 2>&1; then
      NEW_PID=\$CUR_PID
      RECOVERED=true
      break
    fi
  done
  test \"\$RECOVERED\" = 'true'
  SOCK_MODE=\$(sudo stat -c '%a' '${SOCK_PATH}')
  test \"\$SOCK_MODE\" = '660' -o \"\$SOCK_MODE\" = '600'
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r02.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r02.dec
  echo \"PID \${OLD_PID} -> \${NEW_PID}, socket=\${SOCK_MODE}\"
")"; then
  DETAIL="$(printf '%s\n' "$OUT" | tail -n 1)"
  record_result "RES-02" "Deleted Socket Watchdog Auto-Recovery" "PASS" "${DETAIL}; pre-deletion ciphertext decrypted"
else
  record_result "RES-02" "Deleted Socket Watchdog Auto-Recovery" "FAIL" "Watchdog/systemd did not recreate socket within 35s"
fi

# RES-03: Stale Socket File Startup Cleanup
if OUT="$(rssh "
  set -e
  sudo systemctl stop kleidi.service
  sudo install -d -m 0750 -o kleidi -g kleidi \"\$(dirname '${SOCK_PATH}')\"
  sudo touch '${SOCK_PATH}'
  sudo systemctl start kleidi.service
  sudo systemctl is-active --quiet kleidi.service
  sudo test -S '${SOCK_PATH}'
  sudo '${REMOTE_KMSCLIENT}' -socket='${SOCK_PATH}' -mode=full >/dev/null
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r03.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r03.dec
")"; then
  record_result "RES-03" "Stale Socket File Startup Cleanup" "PASS" "Removed stale regular file cleanly, bound socket, KMSv2 + decrypt verified"
else
  record_result "RES-03" "Stale Socket File Startup Cleanup" "FAIL" "Failed to clean up stale socket file on start"
fi

# RES-04: SIGKILL Crash Recovery Under Concurrent Load
if OUT="$(rssh "
  set -e
  sudo systemctl reset-failed kleidi.service >/dev/null 2>&1 || true
  sudo systemctl start kleidi.service
  sudo systemctl is-active --quiet kleidi.service
  OLD_PID=\$(systemctl show -p MainPID --value kleidi.service)
  test -n \"\$OLD_PID\" -a \"\$OLD_PID\" != \"0\"
  ( for _ in 1 2 3; do sudo '${REMOTE_KMSCLIENT}' -socket='${SOCK_PATH}' -mode=full -workers=4 -iters=2 >/dev/null 2>&1 || true; done ) &
  LOAD_BG=\$!
  sleep 0.3
  sudo kill -KILL \"\$OLD_PID\"
  wait \$LOAD_BG >/dev/null 2>&1 || true
  NEW_PID=\$OLD_PID
  RECOVERED=false
  for _ in \$(seq 1 20); do
    sleep 1
    CUR_PID=\$(systemctl show -p MainPID --value kleidi.service)
    if [ \"\$CUR_PID\" != \"0\" ] && [ \"\$CUR_PID\" != \"\$OLD_PID\" ] && sudo test -S '${SOCK_PATH}' && curl -fsS http://${METRICS_ADDR}/healthz >/dev/null 2>&1; then
      NEW_PID=\$CUR_PID
      RECOVERED=true
      break
    fi
  done
  test \"\$RECOVERED\" = 'true'
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r04.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r04.dec
  sudo '${REMOTE_KMSCLIENT}' -socket='${SOCK_PATH}' -mode=full >/dev/null
  echo \"SIGKILL PID \${OLD_PID} -> \${NEW_PID}\"
")"; then
  DETAIL="$(printf '%s\n' "$OUT" | tail -n 1)"
  record_result "RES-04" "SIGKILL Crash Recovery Under Load" "PASS" "${DETAIL}; keystore uncorrupted, KMSv2 & decrypt restored"
else
  record_result "RES-04" "SIGKILL Crash Recovery Under Load" "FAIL" "Service failed to recover after SIGKILL under load"
fi

# RES-05: Disk-Loss Keystore Backup & Restore (Same TPM)
if OUT="$(rssh "
  set -e
  BAK='/var/tmp/kleidi-res05-keys.tar.gz'
  trap 'sudo rm -f \"\$BAK\"' EXIT
  sudo rm -f \"\$BAK\"
  sudo tar -C '${KEYDIR}' -czf \"\$BAK\" .
  sudo systemctl stop kleidi.service
  sudo rm -rf '${KEYDIR:?}/'*
  sudo tar -C '${KEYDIR}' -xzf \"\$BAK\"
  sudo chown -R kleidi:kleidi '${KEYDIR}'
  sudo systemctl start kleidi.service
  sudo systemctl is-active --quiet kleidi.service
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r05.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r05.dec
")"; then
  record_result "RES-05" "Disk-Loss Keystore Backup & Restore" "PASS" "Wiped and restored ${KEYDIR}; active SRK unsealed keys and decrypted prior ciphertext"
else
  record_result "RES-05" "Disk-Loss Keystore Backup & Restore" "FAIL" "Failed to restore sealed keystore on same TPM"
fi

# RES-06: Offline DR Escrow Export, Negative Tamper/Passphrase Guards & Direct Recovery
if OUT="$(rssh "
  set -e
  AUTH=\$(sudo awk -F= '/^KLEIDI_TPM_AUTH=/{sub(/^KLEIDI_TPM_AUTH=/, \"\"); print}' /etc/kleidi/kleidi.env | tail -n 1)
  PASS='Kleidi-Resilience-Escrow-Passphrase-2026!'
  ISO_DIR='/var/tmp/kleidi-res06-keys'
  ISO_CFG='/var/tmp/kleidi-res06-config.json'
  sudo rm -rf \"\$ISO_DIR\" \"\$ISO_CFG\" '${ESCROW_FILE}' /var/tmp/kleidi-res06-bad.json /var/tmp/kleidi-res06-mal.json
  trap 'sudo rm -rf /var/tmp/kleidi-res06-keys /var/tmp/kleidi-res06-config.json /var/tmp/kleidi-res06-bad.json /var/tmp/kleidi-res06-mal.json /var/tmp/kleidi-res06.dec' EXIT

  sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" KLEIDI_ESCROW_PASSPHRASE=\"\$PASS\" \
    /usr/bin/kleidi-kms-plugin tpm escrow-export -configfile='${CFG_PATH}' -out '${ESCROW_FILE}'

  sudo install -d -m 0700 -o kleidi -g kleidi \"\$ISO_DIR\"
  cat <<ICFG | sudo tee \"\$ISO_CFG\" >/dev/null
{
  \"device\": \"/dev/tpmrm0\",
  \"keyDir\": \"/var/tmp/kleidi-res06-keys\",
  \"srkHandle\": \"0x81000001\",
  \"authValueEnv\": \"KLEIDI_TPM_AUTH\",
  \"pcrPolicy\": { \"enabled\": false },
  \"autoInit\": false
}
ICFG
  sudo chown root:kleidi \"\$ISO_CFG\" && sudo chmod 0640 \"\$ISO_CFG\"

  # 1. Wrong passphrase
  if sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" KLEIDI_ESCROW_PASSPHRASE='Wrong-Passphrase-Should-Fail!' \
      /usr/bin/kleidi-kms-plugin tpm escrow-recover -configfile=\"\$ISO_CFG\" -in '${ESCROW_FILE}' >/dev/null 2>&1; then
    echo 'wrong passphrase unexpectedly succeeded' >&2; exit 1
  fi
  # 2. Tampered ciphertext byte
  sudo -u kleidi python3 - '${ESCROW_FILE}' /var/tmp/kleidi-res06-bad.json <<'PY'
import base64, json, sys
d = json.load(open(sys.argv[1]))
raw = bytearray(base64.b64decode(d['ciphertextB64']))
raw[0] ^= 0xff
d['ciphertextB64'] = base64.b64encode(bytes(raw)).decode()
json.dump(d, open(sys.argv[2], 'w'))
PY
  if sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" KLEIDI_ESCROW_PASSPHRASE=\"\$PASS\" \
      /usr/bin/kleidi-kms-plugin tpm escrow-recover -configfile=\"\$ISO_CFG\" -in /var/tmp/kleidi-res06-bad.json >/dev/null 2>&1; then
    echo 'tampered escrow unexpectedly succeeded' >&2; exit 1
  fi
  # 3. Malformed JSON
  printf '{broken-json' | sudo -u kleidi tee /var/tmp/kleidi-res06-mal.json >/dev/null
  if sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" KLEIDI_ESCROW_PASSPHRASE=\"\$PASS\" \
      /usr/bin/kleidi-kms-plugin tpm escrow-recover -configfile=\"\$ISO_CFG\" -in /var/tmp/kleidi-res06-mal.json >/dev/null 2>&1; then
    echo 'malformed escrow unexpectedly succeeded' >&2; exit 1
  fi

  # Confirm isolated keyDir stayed completely empty after negative tests
  test \"\$(sudo ls -A \"\$ISO_DIR\" | wc -l)\" = '0'

  # 4. Valid recovery & offline direct decryption
  sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" KLEIDI_ESCROW_PASSPHRASE=\"\$PASS\" \
    /usr/bin/kleidi-kms-plugin tpm escrow-recover -configfile=\"\$ISO_CFG\" -in '${ESCROW_FILE}'
  sudo cat '${BASE_ENV}' | sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" \
    /usr/bin/kleidi-kms-plugin decrypt -provider=tpm2 -configfile=\"\$ISO_CFG\" -out /var/tmp/kleidi-res06.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res06.dec
")"; then
  record_result "RES-06" "Offline DR Escrow & Tamper/Passphrase Guards" "PASS" "Wrong passphrase, tampered ciphertext & malformed JSON rejected with 0 keys written; clean recover decrypted ciphertext"
else
  record_result "RES-06" "Offline DR Escrow & Tamper/Passphrase Guards" "FAIL" "Escrow negative/recovery drill failed"
fi

# RES-07: Wrong KLEIDI_TPM_AUTH Failure Mode & Recovery
if OUT="$(rssh "
  set -e
  ENV_BAK='/var/tmp/kleidi.env.res07.bak'
  sudo cp /etc/kleidi/kleidi.env \"\$ENV_BAK\"
  restore_env() {
    if sudo test -f \"\$ENV_BAK\"; then
      sudo mv \"\$ENV_BAK\" /etc/kleidi/kleidi.env
      sudo chown root:kleidi /etc/kleidi/kleidi.env
      sudo chmod 0640 /etc/kleidi/kleidi.env
    fi
    sudo systemctl reset-failed kleidi.service >/dev/null 2>&1 || true
    sudo systemctl start kleidi.service >/dev/null 2>&1 || true
  }
  trap restore_env EXIT

  sudo systemctl stop kleidi.service
  TS_BAD=\$(date -u '+%Y-%m-%d %H:%M:%S')
  sudo sed 's/^KLEIDI_TPM_AUTH=.*/KLEIDI_TPM_AUTH=invalid-auth-value-must-fail/' \"\$ENV_BAK\" | sudo tee /etc/kleidi/kleidi.env >/dev/null
  sudo chown root:kleidi /etc/kleidi/kleidi.env && sudo chmod 0640 /etc/kleidi/kleidi.env
  sudo systemctl reset-failed kleidi.service >/dev/null 2>&1 || true
  sudo systemctl start --no-block kleidi.service
  FAIL_SEEN=false
  for _ in \$(seq 1 20); do
    sleep 0.5
    if sudo journalctl -u kleidi.service --since \"\$TS_BAD UTC\" -n 30 --no-pager | grep -qiE 'TPM_RC_AUTH|unseal|auth|status=1/FAILURE|exit-code'; then
      if ! sudo systemctl is-active --quiet kleidi.service; then
        FAIL_SEEN=true
        break
      fi
    fi
  done
  sudo systemctl stop kleidi.service >/dev/null 2>&1 || true
  test \"\$FAIL_SEEN\" = 'true'

  # Restore valid config via trap function and verify full recovery
  restore_env
  trap - EXIT
  sudo systemctl is-active --quiet kleidi.service
  test \"\$(curl -fsS http://${METRICS_ADDR}/healthz)\" = 'ok'
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r07.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r07.dec
")"; then
  record_result "RES-07" "Wrong KLEIDI_TPM_AUTH Failure & Recovery" "PASS" "Rejected bad authValue without clobbering SRK/keys; clean restore recovered active decryption"
else
  record_result "RES-07" "Wrong KLEIDI_TPM_AUTH Failure & Recovery" "FAIL" "Wrong authValue test or recovery failed"
fi

# RES-08: Concurrent /dev/tpmrm0 Load + Live KEK Rotation + Healthz
if OUT="$(rssh "
  set -e
  sudo systemctl start kleidi.service
  sudo systemctl is-active --quiet kleidi.service
  AUTH=\$(sudo awk -F= '/^KLEIDI_TPM_AUTH=/{sub(/^KLEIDI_TPM_AUTH=/, \"\"); print}' /etc/kleidi/kleidi.env | tail -n 1)
  ( for _ in 1 2 3 4; do sudo '${REMOTE_KMSCLIENT}' -socket='${SOCK_PATH}' -mode=full -workers=4 -iters=2 >/dev/null; done ) &
  BG_LOAD=\$!
  HPASS=true
  for _ in 1 2 3; do
    test \"\$(curl -fsS http://${METRICS_ADDR}/healthz)\" = 'ok' || HPASS=false
    sleep 0.1
  done
  NEW_KID=\$(sudo -u kleidi env KLEIDI_TPM_AUTH=\"\$AUTH\" /usr/bin/kleidi-kms-plugin tpm rotate -configfile='${CFG_PATH}' | awk -F= '/activeKeyID=/{print \$2}' | tail -n 1)
  wait \$BG_LOAD
  test \"\$HPASS\" = 'true'
  test -n \"\$NEW_KID\"
  sudo systemctl restart kleidi.service
  sudo systemctl is-active --quiet kleidi.service
  STATUS_OUT=\$(sudo /usr/bin/kleidi-kms-plugin status -socket='${SOCK_PATH}')
  echo \"\$STATUS_OUT\" | grep -q \"key_id=\${NEW_KID}\"
  printf 'kleidi-resilience-rotated-secret-%s\n' '${SHORT_SHA}' > '${ROT_PLAIN}'
  sudo /usr/bin/kleidi-kms-plugin encrypt -socket='${SOCK_PATH}' -in '${ROT_PLAIN}' -out '${ROT_ENV}'
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r08-hist.dec
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${ROT_ENV}' -out /var/tmp/kleidi-res-r08-new.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r08-hist.dec
  sudo cmp -s '${ROT_PLAIN}' /var/tmp/kleidi-res-r08-new.dec
  echo \"rotated_key=\${NEW_KID}\"
")"; then
  DETAIL="$(printf '%s\n' "$OUT" | tail -n 1)"
  record_result "RES-08" "Concurrent Load + Live Rotation + Healthz" "PASS" "${DETAIL}; /healthz healthy throughout; historical & rotated envelopes decrypted"
else
  record_result "RES-08" "Concurrent Load + Live Rotation + Healthz" "FAIL" "Concurrent load + rotation failed"
fi

# RES-09: Package Upgrade & Uninstall Preservation
if OUT="$(rssh "
  set -e
  CFG_SHA_BEFORE=\$(sudo sha256sum /etc/kleidi/config.json /etc/kleidi/kleidi.env | sha256sum | awk '{print \$1}')
  KEYS_COUNT_BEFORE=\$(sudo ls -1 '${KEYDIR}' | wc -l)

  if [ '${PKG_MGR}' = 'deb' ]; then
    sudo DEBIAN_FRONTEND=noninteractive dpkg -i --force-confdef --force-confold '${REMOTE_PKG}' >/dev/null
    test \"\$(sudo sha256sum /etc/kleidi/config.json /etc/kleidi/kleidi.env | sha256sum | awk '{print \$1}')\" = \"\$CFG_SHA_BEFORE\"
    sudo dpkg -r kleidi >/dev/null
    test \"\$(sudo sha256sum /etc/kleidi/config.json /etc/kleidi/kleidi.env | sha256sum | awk '{print \$1}')\" = \"\$CFG_SHA_BEFORE\"
    test \"\$(sudo ls -1 '${KEYDIR}' | wc -l)\" = \"\$KEYS_COUNT_BEFORE\"
    sudo DEBIAN_FRONTEND=noninteractive dpkg -i --force-confdef --force-confold '${REMOTE_PKG}' >/dev/null
  else
    sudo rpm -Uvh --replacepkgs --nosignature '${REMOTE_PKG}' >/dev/null
    test \"\$(sudo sha256sum /etc/kleidi/config.json /etc/kleidi/kleidi.env | sha256sum | awk '{print \$1}')\" = \"\$CFG_SHA_BEFORE\"
    sudo rpm -e kleidi >/dev/null
    test \"\$(sudo ls -1 '${KEYDIR}' | wc -l)\" = \"\$KEYS_COUNT_BEFORE\"
    sudo test -f /etc/kleidi/kleidi.env -o -f /etc/kleidi/kleidi.env.rpmsave
    sudo rpm -ivh --nosignature '${REMOTE_PKG}' >/dev/null
    for f in config.json kleidi.env; do
      if sudo test -f \"/etc/kleidi/\${f}.rpmsave\"; then
        sudo mv \"/etc/kleidi/\${f}.rpmsave\" \"/etc/kleidi/\${f}\"
        sudo chown root:kleidi \"/etc/kleidi/\${f}\"
        sudo chmod 0640 \"/etc/kleidi/\${f}\"
      fi
    done
    test \"\$(sudo sha256sum /etc/kleidi/config.json /etc/kleidi/kleidi.env | sha256sum | awk '{print \$1}')\" = \"\$CFG_SHA_BEFORE\"
  fi

  sudo systemctl enable --now kleidi.service
  sudo systemctl is-active --quiet kleidi.service
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r09-base.dec
  sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${ROT_ENV}' -out /var/tmp/kleidi-res-r09-rot.dec
  sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r09-base.dec
  sudo cmp -s '${ROT_PLAIN}' /var/tmp/kleidi-res-r09-rot.dec
  echo \"keys_preserved=\${KEYS_COUNT_BEFORE}\"
")"; then
  DETAIL="$(printf '%s\n' "$OUT" | tail -n 1)"
  record_result "RES-09" "Package Upgrade & Uninstall Preservation" "PASS" "${PKG_MGR} upgrade + remove + reinstall preserved configs & keystore (${DETAIL})"
else
  record_result "RES-09" "Package Upgrade & Uninstall Preservation" "FAIL" "Package upgrade/remove altered configs or keystore"
fi

# RES-10: MAC Policy Audit (AppArmor / SELinux)
if OUT="$(rssh "
  set -e
  if printf '%s' '${MAC_ENGINE}' | grep -q '^selinux:'; then
    if command -v ausearch >/dev/null 2>&1; then
      DENIALS=\$(sudo ausearch --input-logs -m avc -ts recent </dev/null 2>/dev/null | grep -c kleidi || true)
    else
      DENIALS=\$(sudo journalctl -k --since '15 minutes ago' --no-pager 2>/dev/null | grep -i 'avc:.*denied' | grep -c kleidi || true)
    fi
    test \"\$DENIALS\" -eq 0
    echo \"selinux_denials=0\"
  else
    DENIALS=\$(sudo dmesg -T 2>/dev/null | grep -i 'apparmor=\"DENIED\"' | grep -c kleidi || true)
    test \"\$DENIALS\" -eq 0
    echo \"apparmor_denials=0\"
  fi
")"; then
  DETAIL="$(printf '%s\n' "$OUT" | tail -n 1)"
  record_result "RES-10" "MAC Policy Audit (${MAC_ENGINE})" "PASS" "Zero denials for kleidi (${DETAIL})"
else
  record_result "RES-10" "MAC Policy Audit (${MAC_ENGINE})" "FAIL" "Detected MAC policy denials for kleidi"
fi

# RES-11: Full VM Reboot Persistence (optional --reboot)
if [ "$DO_REBOOT" = "true" ]; then
  UPTIME_BEFORE="$(rssh 'uptime -s')"
  PRE_KID="$(rssh "sudo /usr/bin/kleidi-kms-plugin status -socket='${SOCK_PATH}' | awk -F= '{print \$NF}'")"
  echo "==> Rebooting ${HOST} (previous boot: ${UPTIME_BEFORE})"
  rssh 'sudo systemctl reboot' >/dev/null 2>&1 || true

  RECONNECTED=false
  for _ in $(seq 1 45); do
    sleep 2
    if UP_NOW="$(rssh 'uptime -s' 2>/dev/null)" && [ -n "$UP_NOW" ] && [ "$UP_NOW" != "$UPTIME_BEFORE" ]; then
      RECONNECTED=true
      break
    fi
  done

  if [ "$RECONNECTED" = "true" ] && rssh "
    set -e
    for _ in \$(seq 1 15); do
      if sudo systemctl is-active --quiet kleidi.service && curl -fsS http://${METRICS_ADDR}/healthz >/dev/null 2>&1; then
        break
      fi
      sleep 1
    done
    sudo systemctl is-active --quiet kleidi.service
    test \"\$(curl -fsS http://${METRICS_ADDR}/healthz)\" = 'ok'
    sudo /usr/bin/kleidi-kms-plugin status -socket='${SOCK_PATH}' | grep -q \"key_id=${PRE_KID}\"
    sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${BASE_ENV}' -out /var/tmp/kleidi-res-r11-base.dec
    sudo /usr/bin/kleidi-kms-plugin decrypt -socket='${SOCK_PATH}' -in '${ROT_ENV}' -out /var/tmp/kleidi-res-r11-rot.dec
    sudo cmp -s '${BASE_PLAIN}' /var/tmp/kleidi-res-r11-base.dec
    sudo cmp -s '${ROT_PLAIN}' /var/tmp/kleidi-res-r11-rot.dec
    sudo '${REMOTE_KMSCLIENT}' -socket='${SOCK_PATH}' -mode=full >/dev/null
  "; then
    UPTIME_AFTER="$(rssh 'uptime -s')"
    record_result "RES-11" "Full VM Reboot Persistence" "PASS" "Rebooted (${UPTIME_BEFORE} -> ${UPTIME_AFTER}); auto-started with KeyID \`${PRE_KID}\`, decrypted pre-reboot & rotated envelopes"
  else
    record_result "RES-11" "Full VM Reboot Persistence" "FAIL" "VM reboot recovery or post-reboot verification failed"
  fi
else
  record_result "RES-11" "Full VM Reboot Persistence" "SKIP" "Skipped (pass --reboot to execute VM reboot check)"
fi

# Clean temporary test files while leaving persistent /var/lib/kleidi/tpm2/keys and /var/tmp/ubuntu-* intact
rssh "sudo rm -f '${BASE_PLAIN}' '${BASE_ENV}' '${ROT_PLAIN}' '${ROT_ENV}' '${ESCROW_FILE}' /var/tmp/kleidi-res-*.dec" >/dev/null 2>&1 || true

mkdir -p "$(dirname "$REPORT_PATH")"
{
  cat <<EOF
# Kleidi VM Resilience & DR QA Report — ${OS_NAME} (\`${SHORT_SHA}\`)

- **Date (UTC):** $(date -u +"%Y-%m-%dT%H:%M:%SZ")
- **Target Host:** \`${HOST}\` (\`${OS_NAME}\`, kernel \`${KERNEL}\`, arch \`${VM_ARCH}\`)
- **Package Tested:** \`${PKG_BASE}\` (installed version \`${PKG_VER}\`, format \`${PKG_MGR}\`)
- **TPM Device:** \`${TPM_DEV}\`
- **MAC Engine:** \`${MAC_ENGINE}\`
- **Git Commit:** \`${SHORT_SHA}\`
- **Summary:** **${PASS_COUNT} PASS**, **${FAIL_COUNT} FAIL**, **${SKIP_COUNT} SKIP**

| ID | Test Case | Status | Evidence |
| :--- | :--- | :--- | :--- |
EOF
  printf '%s\n' "${RESULTS_ROWS[@]}"
  cat <<EOF

Generated cleanly by [\`scripts/qa/run-vm-resilience-qa.sh\`](../../scripts/qa/run-vm-resilience-qa.sh) against [\`docs/resilience-dr-test-matrix.md\`](../resilience-dr-test-matrix.md).
EOF
} > "$REPORT_PATH"

echo "==> Report written to ${REPORT_PATH}"
if [ "$FAIL_COUNT" -ne 0 ]; then
  echo "VM RESILIENCE QA FAILED (${FAIL_COUNT} failing checks)" >&2
  exit 1
fi
echo "VM RESILIENCE QA PASSED (${PASS_COUNT} PASS, ${SKIP_COUNT} SKIP)"
