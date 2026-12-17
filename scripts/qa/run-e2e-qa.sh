#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

COMMIT_SHORT="$(git rev-parse --short HEAD)"
COMMIT_FULL="$(git rev-parse HEAD)"
BRANCH="$(git branch --show-current || echo detached)"
QA_DATE="$(date -u '+%Y-%m-%d')"
REPORT_FILE="$ROOT_DIR/docs/qa/qa-${COMMIT_SHORT}.md"
WORKDIR="$(mktemp -d /tmp/kleidi-qa.XXXXXX)"

CONTAINERS=(
  kleidi-hsm-qa
  kleidi-hsm-rot-qa
  vault-cert-qa
  kleidi-vault-cert-qa
  etcd-qa
  kube-apiserver-qa
  vault-k8s-qa
  kleidi-k8s-vault-qa
  kleidi-k8s-softhsm-qa
  kleidi-pure-tpm2-qa
  vault-phase8-qa
)

SWTPM_CTRLS=()
HOST_PIDS=()

TEMP_IMAGES=(
  localhost/kleidi-kms-plugin:pure-qa
  localhost/kleidi-kms-plugin:vault-qa
  localhost/kleidi-kms-plugin:hsm-qa
  localhost/kleidi-kms-init:hsm-qa
)

stop_swtpm() {
  local ctrl="$1"
  if [[ -S "$ctrl" ]]; then
    python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
s.connect(sys.argv[1])
s.sendall(b"\x00\x00\x00\x03")
s.close()
' "$ctrl" >/dev/null 2>&1 || true
  fi
}

cleanup_containers() {
  for p in "${HOST_PIDS[@]:-}"; do
    if [[ -n "$p" ]] && kill -0 "$p" >/dev/null 2>&1; then
      kill -TERM "$p" >/dev/null 2>&1 || true
      wait "$p" >/dev/null 2>&1 || true
    fi
  done
  HOST_PIDS=()
  for c_sock in "${SWTPM_CTRLS[@]:-}"; do
    if [[ -n "$c_sock" ]]; then
      stop_swtpm "$c_sock"
    fi
  done
  SWTPM_CTRLS=()
  for c in "${CONTAINERS[@]}"; do
    podman unpause "$c" >/dev/null 2>&1 || true
    podman rm -f "$c" >/dev/null 2>&1 || true
  done
}

cleanup() {
  cleanup_containers
  for img in "${TEMP_IMAGES[@]}"; do
    podman rmi -f "$img" >/dev/null 2>&1 || true
  done
  rm -rf "$WORKDIR"
}
on_err() {
  local rc=$?
  echo "QA FAILED at line $1 (exit $rc)" >&2
  for c in "${CONTAINERS[@]}"; do
    if podman container exists "$c" >/dev/null 2>&1; then
      echo "--- Logs for $c ---" >&2
      podman logs --tail 30 "$c" >&2 || true
    fi
  done
  exit "$rc"
}
trap 'on_err $LINENO' ERR
trap cleanup EXIT

cleanup_containers

wait_for_socket() {
  local sock="$1"
  for _ in $(seq 1 40); do
    if [[ -S "$sock" ]]; then
      return 0
    fi
    sleep 0.5
  done
  echo "Timed out waiting for socket: $sock" >&2
  return 1
}

wait_for_url() {
  local url="$1"
  shift
  for _ in $(seq 1 60); do
    if curl -sf "$@" "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  echo "Timed out waiting for URL: $url" >&2
  return 1
}

echo "==> [QA] Starting repeatable E2E QA on $BRANCH ($COMMIT_SHORT)"

# Component versions
GO_VER="$(go version)"
GRYPE_VER="$(grype version -o json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("version","unknown"))' || grype version | head -n 1)"
PODMAN_VER="$(podman --version)"
KUBECTL_VER="$(kubectl version --client -o json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["clientVersion"]["gitVersion"])' || kubectl version --client)"

# Build host kmsclient and kleidi binary
mkdir -p "$WORKDIR/bin"
KMSCLIENT="$WORKDIR/bin/kmsclient"
KLEIDI_BIN="$WORKDIR/bin/kleidi-kms-plugin"
KLEIDI_PURE_BIN="$WORKDIR/bin/kleidi-kms-plugin-pure"
CONTAINER_BIN="$WORKDIR/bin/kleidi-kms-plugin-container"

echo "==> [Phase 1] Static checks, gosec, NOTICE check, race tests, pure-Go/CGO builds & Grype scans"
make vet
GOSEC_OUT="$(make gosec 2>&1)"
echo "$GOSEC_OUT"
GOSEC_SUMMARY="$(echo "$GOSEC_OUT" | sed -r 's/\x1B\[[0-9;]*[[:alpha:]]//g' | awk '/Issues :/{print $0}' | tail -n 1 | xargs)"
./scripts/generate-notice.sh --check
CGO_ENABLED=0 go test -count=1 ./...
RACE_OUT="$(go test -count=1 -race -v -cover ./...)"
echo "$RACE_OUT"

RACE_SUMMARY="$(echo "$RACE_OUT" | grep -E '^ok|^github.com/.+0\.0%|\?\s+github.com/' | sed 's/^/  - /')"

CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.kleidiVersion=${COMMIT_SHORT}-qa" -o "$KLEIDI_PURE_BIN" ./cmd/kleidi
CGO_ENABLED=1 GO111MODULE=on go build -ldflags "-X main.kleidiVersion=${COMMIT_SHORT}-qa" -o "$KLEIDI_BIN" ./cmd/kleidi
go build -o "$KMSCLIENT" ./scripts/qa/kmsclient

podman build -f Containerfile-kleidi-kms-pure -t localhost/kleidi-kms-plugin:pure-qa --build-arg VERSION="${COMMIT_SHORT}-qa" .
podman build -f Containerfile-kleidi-kms-vault -t localhost/kleidi-kms-plugin:vault-qa --build-arg VERSION="${COMMIT_SHORT}-qa" .
podman build -f Containerfile-kleidi-kms-hsm -t localhost/kleidi-kms-plugin:hsm-qa --build-arg VERSION="${COMMIT_SHORT}-qa" .
podman build -f configuration/kleidi-init/Containerfile -t localhost/kleidi-kms-init:hsm-qa .

PURE_IMG_SIZE="$(podman inspect -f '{{.Size}}' localhost/kleidi-kms-plugin:pure-qa)"
HSM_IMG_SIZE="$(podman inspect -f '{{.Size}}' localhost/kleidi-kms-plugin:hsm-qa)"
INIT_IMG_SIZE="$(podman inspect -f '{{.Size}}' localhost/kleidi-kms-init:hsm-qa)"
[[ "$PURE_IMG_SIZE" -lt 47185920 ]]
for img in localhost/kleidi-kms-plugin:pure-qa localhost/kleidi-kms-plugin:vault-qa localhost/kleidi-kms-plugin:hsm-qa localhost/kleidi-kms-init:hsm-qa; do
  IMG_USER="$(podman inspect -f '{{.Config.User}}' "$img")"
  [[ "$IMG_USER" == "65532:65532" ]]
done

# Extract compiled binary from container for Grype file scan
CID_EXTRACT="$(podman create localhost/kleidi-kms-plugin:pure-qa)"
podman cp "$CID_EXTRACT:/kleidi-kms-plugin" "$CONTAINER_BIN"
podman rm "$CID_EXTRACT" >/dev/null

GRYPE_REPO="$(grype dir:. -q || true)"
GRYPE_BIN="$(grype "file:${KLEIDI_BIN}" -q || true)"
GRYPE_PURE_BIN="$(grype "file:${KLEIDI_PURE_BIN}" -q || true)"
GRYPE_CTR="$(grype "file:${CONTAINER_BIN}" -q || true)"
echo "$GRYPE_REPO"
echo "$GRYPE_BIN"
echo "$GRYPE_PURE_BIN"
echo "$GRYPE_CTR"
[[ "$GRYPE_REPO" == *"No vulnerabilities found"* ]]
[[ "$GRYPE_BIN" == *"No vulnerabilities found"* ]]
[[ "$GRYPE_PURE_BIN" == *"No vulnerabilities found"* ]]
[[ "$GRYPE_CTR" == *"No vulnerabilities found"* ]]

scan_image_archive() {
  local img="$1"
  local tar="$WORKDIR/$(echo "$img" | tr '/:' '__').tar"
  podman save -o "$tar" "$img"
  local out
  out="$(grype "docker-archive:${tar}" --only-fixed --fail-on high -q || true)"
  rm -f "$tar"
  if [[ "$out" != *"No vulnerabilities found"* ]]; then
    echo "Unexpected fixed vulnerabilities in $img: $out" >&2
    return 1
  fi
  echo "$out"
}

GRYPE_IMG_PURE="$(scan_image_archive localhost/kleidi-kms-plugin:pure-qa)"
GRYPE_IMG_VAULT="$(scan_image_archive localhost/kleidi-kms-plugin:vault-qa)"
GRYPE_IMG_HSM="$(scan_image_archive localhost/kleidi-kms-plugin:hsm-qa)"
GRYPE_IMG_INIT="$(scan_image_archive localhost/kleidi-kms-init:hsm-qa)"

echo "==> [Phase 2] SoftHSM / PKCS#11 KMSv2 E2E, socket perms, /metrics & multi-key rotation"
mkdir -p "$WORKDIR/hsm/tokens" "$WORKDIR/hsm/cfg" "$WORKDIR/hsm/sock"
chmod 0777 "$WORKDIR/hsm/tokens" "$WORKDIR/hsm/sock"

podman run --rm \
  --userns=keep-id:uid=65532,gid=65532 \
  --entrypoint /bin/sh \
  -v "$WORKDIR/hsm/tokens:/var/lib/softhsm/tokens:Z" \
  localhost/kleidi-kms-init:hsm-qa \
  -c 'softhsm2-util --init-token --free --label "kleidi-kms-plugin" --so-pin 1234 --pin 1234 && pkcs11-tool --module /usr/lib64/softhsm/libsofthsm.so --token-label "kleidi-kms-plugin" --login --pin 1234 --keygen --key-type aes:32 --label "kleidi-kms-plugin" && pkcs11-tool --module /usr/lib64/softhsm/libsofthsm.so --token-label "kleidi-kms-plugin" --login --pin 1234 --keygen --key-type aes:32 --label "kleidi-v2"'

cat > "$WORKDIR/hsm/cfg/config.json" <<'EOF'
{
  "tokenLabel": "kleidi-kms-plugin",
  "pin": "1234",
  "path": "/usr/lib64/softhsm/libsofthsm.so"
}
EOF

podman run -d --name kleidi-hsm-qa --network=host \
  --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/hsm/tokens:/var/lib/softhsm/tokens:Z" \
  -v "$WORKDIR/hsm/cfg:/opt/kleidi:ro,Z" \
  -v "$WORKDIR/hsm/sock:/tmp/kleidi:Z" \
  localhost/kleidi-kms-plugin:hsm-qa \
  -provider=softhsm -configfile=/opt/kleidi/config.json -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket -socket-mode=0600 -metrics-addr=127.0.0.1:19091 -debugmode

HSM_SOCK="$WORKDIR/hsm/sock/kleidi-kms-plugin.socket"
wait_for_socket "$HSM_SOCK"
HSM_SOCK_MODE="$(stat -c '%a' "$HSM_SOCK")"
[[ "$HSM_SOCK_MODE" == "600" ]]

HSM_FULL_OUT="$("$KMSCLIENT" -socket="$HSM_SOCK" -mode=full)"
echo "$HSM_FULL_OUT"
"$KMSCLIENT" -socket="$HSM_SOCK" -mode=encrypt -plaintext="hsm-v1-secret" -out="$WORKDIR/hsm/v1.json"

HSM_METRICS_OUT="$(curl -sf http://127.0.0.1:19091/metrics)"
HSM_HEALTHZ_OUT="$(curl -sf http://127.0.0.1:19091/healthz | tr -d '\n')"
echo "$HSM_METRICS_OUT" | grep -q 'kleidi_kms_requests_total'
echo "$HSM_METRICS_OUT" | grep -q 'kleidi_kms_provider_healthy{provider="pkcs11"} 1'
echo "$HSM_METRICS_OUT" | grep -q 'kleidi_kms_active_key_info{key_id="kleidi-kms-plugin",provider="pkcs11"} 1'
[[ "$HSM_HEALTHZ_OUT" == "ok" ]]

HSM_LOG_UID="$(podman logs kleidi-hsm-qa 2>&1 | grep -m 1 'qa-enc-small-string' || true)"
podman stop -t 5 kleidi-hsm-qa >/dev/null
HSM_EXIT="$(podman inspect -f '{{.State.ExitCode}}' kleidi-hsm-qa)"
podman rm kleidi-hsm-qa >/dev/null
[[ "$HSM_EXIT" == "0" ]]

# Test multi-key label rotation on SoftHSM
cat > "$WORKDIR/hsm/cfg/config-rot.json" <<'EOF'
{
  "tokenLabel": "kleidi-kms-plugin",
  "pin": "1234",
  "path": "/usr/lib64/softhsm/libsofthsm.so",
  "activeKeyLabel": "kleidi-v2",
  "keyLabels": ["kleidi-kms-plugin", "kleidi-v2"]
}
EOF

podman run -d --name kleidi-hsm-rot-qa --network=host \
  --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/hsm/tokens:/var/lib/softhsm/tokens:Z" \
  -v "$WORKDIR/hsm/cfg:/opt/kleidi:ro,Z" \
  -v "$WORKDIR/hsm/sock:/tmp/kleidi:Z" \
  localhost/kleidi-kms-plugin:hsm-qa \
  -provider=softhsm -configfile=/opt/kleidi/config-rot.json -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket -socket-mode=0660 -debugmode

wait_for_socket "$HSM_SOCK"
HSM_ROT_SOCK_MODE="$(stat -c '%a' "$HSM_SOCK")"
[[ "$HSM_ROT_SOCK_MODE" == "660" ]]
HSM_ROT_STATUS="$("$KMSCLIENT" -socket="$HSM_SOCK" -mode=status)"
echo "$HSM_ROT_STATUS" | grep -q 'key_id=kleidi-v2'
HSM_ROT_ENC="$("$KMSCLIENT" -socket="$HSM_SOCK" -mode=encrypt -plaintext="hsm-v2-secret" -out="$WORKDIR/hsm/v2.json")"
HSM_ROT_DEC_V1="$("$KMSCLIENT" -socket="$HSM_SOCK" -mode=decrypt -plaintext="hsm-v1-secret" -in="$WORKDIR/hsm/v1.json")"
HSM_ROT_DEC_V2="$("$KMSCLIENT" -socket="$HSM_SOCK" -mode=decrypt -plaintext="hsm-v2-secret" -in="$WORKDIR/hsm/v2.json")"
podman stop -t 5 kleidi-hsm-rot-qa >/dev/null
HSM_ROT_EXIT="$(podman inspect -f '{{.State.ExitCode}}' kleidi-hsm-rot-qa)"
podman rm kleidi-hsm-rot-qa >/dev/null
[[ "$HSM_ROT_EXIT" == "0" ]]

echo "==> [Phase 3] Vault mTLS cert auth, rotation sync, bg LifetimeWatcher renewal & non-fatal degraded Status"
mkdir -p "$WORKDIR/vault-cert/tls" "$WORKDIR/vault-cert/cfg" "$WORKDIR/vault-cert/sock"
chmod 0777 "$WORKDIR/vault-cert/sock"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORKDIR/vault-cert/tls/ca.key" -out "$WORKDIR/vault-cert/tls/ca.crt" -days 2 -subj "/CN=kleidi-qa-ca" 2>/dev/null
cat > "$WORKDIR/vault-cert/tls/ext.cnf" <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth,clientAuth
EOF
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/vault-cert/tls/server.key" -out "$WORKDIR/vault-cert/tls/server.csr" -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$WORKDIR/vault-cert/tls/server.csr" -CA "$WORKDIR/vault-cert/tls/ca.crt" -CAkey "$WORKDIR/vault-cert/tls/ca.key" -CAcreateserial -out "$WORKDIR/vault-cert/tls/server.crt" -days 2 -extfile "$WORKDIR/vault-cert/tls/ext.cnf" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/vault-cert/tls/client.key" -out "$WORKDIR/vault-cert/tls/client.csr" -subj "/CN=kleidi" 2>/dev/null
openssl x509 -req -in "$WORKDIR/vault-cert/tls/client.csr" -CA "$WORKDIR/vault-cert/tls/ca.crt" -CAkey "$WORKDIR/vault-cert/tls/ca.key" -CAcreateserial -out "$WORKDIR/vault-cert/tls/client.crt" -days 2 -extfile "$WORKDIR/vault-cert/tls/ext.cnf" 2>/dev/null
chmod 0644 "$WORKDIR/vault-cert/tls/"*

cat > "$WORKDIR/vault-cert/cfg/vault.hcl" <<'EOF'
storage "inmem" {}
listener "tcp" {
  address            = "127.0.0.1:18200"
  tls_cert_file      = "/vault/tls/server.crt"
  tls_key_file       = "/vault/tls/server.key"
  tls_client_ca_file = "/vault/tls/ca.crt"
}
disable_mlock = true
EOF

podman run -d --name vault-cert-qa --network=host \
  -v "$WORKDIR/vault-cert/tls:/vault/tls:ro,Z" \
  -v "$WORKDIR/vault-cert/cfg:/vault/cfg:ro,Z" \
  docker.io/hashicorp/vault:latest vault server -config=/vault/cfg/vault.hcl

# Wait for sealed HTTPS endpoint
for _ in $(seq 1 40); do
  if curl -sk --cacert "$WORKDIR/vault-cert/tls/ca.crt" https://127.0.0.1:18200/v1/sys/seal-status >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

INIT_JSON="$(podman exec -e VAULT_ADDR=https://127.0.0.1:18200 -e VAULT_CACERT=/vault/tls/ca.crt vault-cert-qa vault operator init -key-shares=1 -key-threshold=1 -format=json)"
UNSEAL_KEY="$(echo "$INIT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["unseal_keys_b64"][0])')"
VAULT_ROOT_TOKEN="$(echo "$INIT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["root_token"])')"
podman exec -e VAULT_ADDR=https://127.0.0.1:18200 -e VAULT_CACERT=/vault/tls/ca.crt vault-cert-qa vault operator unseal "$UNSEAL_KEY" >/dev/null
VAULT_CERT_VER="$(podman exec -e VAULT_ADDR=https://127.0.0.1:18200 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TOKEN="$VAULT_ROOT_TOKEN" vault-cert-qa vault version)"

podman exec -i -e VAULT_ADDR=https://127.0.0.1:18200 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TOKEN="$VAULT_ROOT_TOKEN" vault-cert-qa sh -c '
  vault secrets enable transit
  vault write -f transit/keys/kleidi
  vault policy write kleidi - <<EOP
path "transit/encrypt/kleidi" { capabilities = ["update"] }
path "transit/decrypt/kleidi" { capabilities = ["update"] }
path "transit/keys/kleidi"    { capabilities = ["read"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self"  { capabilities = ["update"] }
EOP
  vault auth enable -path=certauth cert
  vault write auth/certauth/certs/kleidi display_name=kleidi certificate=@/vault/tls/ca.crt token_policies=kleidi token_ttl=15s token_max_ttl=300s
' >/dev/null

cat > "$WORKDIR/vault-cert/cfg/kleidi.json" <<'EOF'
{
  "namespace": "",
  "transitkey": "kleidi",
  "vaultrole": "kleidi",
  "address": "https://127.0.0.1:18200",
  "transitpath": "transit",
  "authmethod": "cert",
  "authpath": "certauth"
}
EOF

podman run -d --name kleidi-vault-cert-qa --network=host \
  --userns=keep-id:uid=65532,gid=65532 \
  -e VAULT_CACERT=/etc/kleidi/tls/ca.crt \
  -e VAULT_CLIENT_CERT=/etc/kleidi/tls/client.crt \
  -e VAULT_CLIENT_KEY=/etc/kleidi/tls/client.key \
  -v "$WORKDIR/vault-cert/tls:/etc/kleidi/tls:ro,Z" \
  -v "$WORKDIR/vault-cert/cfg/kleidi.json:/opt/kleidi/config.json:ro,Z" \
  -v "$WORKDIR/vault-cert/sock:/tmp/kleidi:Z" \
  localhost/kleidi-kms-plugin:vault-qa \
  -provider=hvault -configfile=/opt/kleidi/config.json -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket -socket-mode=0600 -metrics-addr=127.0.0.1:19092 -debugmode

VAULT_SOCK="$WORKDIR/vault-cert/sock/kleidi-kms-plugin.socket"
wait_for_socket "$VAULT_SOCK"
VAULT_SOCK_MODE="$(stat -c '%a' "$VAULT_SOCK")"
[[ "$VAULT_SOCK_MODE" == "600" ]]

VAULT_FULL_OUT="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=full)"
echo "$VAULT_FULL_OUT"
VAULT_ENC_V1="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=encrypt -plaintext="vault-v1-secret" -out="$WORKDIR/vault-cert/v1.json")"

# Rotate key and encrypt immediately without prior Status()
podman exec -e VAULT_ADDR=https://127.0.0.1:18200 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TOKEN="$VAULT_ROOT_TOKEN" vault-cert-qa vault write -f transit/keys/kleidi/rotate >/dev/null
VAULT_ENC_V2="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=encrypt -plaintext="vault-v2-secret" -out="$WORKDIR/vault-cert/v2.json")"
echo "$VAULT_ENC_V2" | grep -q 'kleidi-kms-plugin_2_'
VAULT_DEC_V1="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=decrypt -plaintext="vault-v1-secret" -in="$WORKDIR/vault-cert/v1.json")"
VAULT_DEC_V2="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=decrypt -plaintext="vault-v2-secret" -in="$WORKDIR/vault-cert/v2.json")"

# Wait for background LifetimeWatcher renewal without calling Status()
RENEW_LOG=""
for _ in $(seq 1 20); do
  RENEW_LOG="$(podman logs kleidi-vault-cert-qa 2>&1 | grep -m 1 'Token renew successful.' || true)"
  if [[ -n "$RENEW_LOG" ]]; then
    break
  fi
  sleep 1
done
[[ -n "$RENEW_LOG" ]]

VAULT_METRICS_OUT="$(curl -sf http://127.0.0.1:19092/metrics)"
echo "$VAULT_METRICS_OUT" | grep -q 'kleidi_kms_provider_healthy{provider="hvault"} 1'

# Verify non-fatal degraded Status() when Vault becomes unreachable
podman pause vault-cert-qa >/dev/null
VAULT_DEGRADED_OUT="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=expect-status-fail)"
echo "$VAULT_DEGRADED_OUT"
VAULT_PLUGIN_ALIVE="$(podman inspect -f '{{.State.Running}}' kleidi-vault-cert-qa)"
[[ "$VAULT_PLUGIN_ALIVE" == "true" ]]
podman unpause vault-cert-qa >/dev/null
VAULT_RECOVERED_OUT="$("$KMSCLIENT" -socket="$VAULT_SOCK" -mode=status)"
echo "$VAULT_RECOVERED_OUT"

VAULT_LOG_UID="$(podman logs kleidi-vault-cert-qa 2>&1 | grep -m 1 'qa-enc-small-string' || true)"
podman stop -t 5 kleidi-vault-cert-qa >/dev/null
VAULT_EXIT="$(podman inspect -f '{{.State.ExitCode}}' kleidi-vault-cert-qa)"
podman rm -f kleidi-vault-cert-qa vault-cert-qa >/dev/null
[[ "$VAULT_EXIT" == "0" ]]

echo "==> [Phase 4] Real Kubernetes + etcd + Vault K8s auth & rotation"
mkdir -p "$WORKDIR/k8s/pki" "$WORKDIR/k8s/cfg" "$WORKDIR/k8s/sock" "$WORKDIR/k8s/vault-cfg"
chmod 0777 "$WORKDIR/k8s/sock"

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORKDIR/k8s/pki/ca.key" -out "$WORKDIR/k8s/pki/ca.crt" -days 2 -subj "/CN=k8s-qa-ca" 2>/dev/null
cat > "$WORKDIR/k8s/pki/api.cnf" <<'EOF'
subjectAltName=DNS:kubernetes,DNS:kubernetes.default,DNS:kubernetes.default.svc,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/k8s/pki/apiserver.key" -out "$WORKDIR/k8s/pki/apiserver.csr" -subj "/CN=kube-apiserver" 2>/dev/null
openssl x509 -req -in "$WORKDIR/k8s/pki/apiserver.csr" -CA "$WORKDIR/k8s/pki/ca.crt" -CAkey "$WORKDIR/k8s/pki/ca.key" -CAcreateserial -out "$WORKDIR/k8s/pki/apiserver.crt" -days 2 -extfile "$WORKDIR/k8s/pki/api.cnf" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/k8s/pki/admin.key" -out "$WORKDIR/k8s/pki/admin.csr" -subj "/CN=admin/O=system:masters" 2>/dev/null
openssl x509 -req -in "$WORKDIR/k8s/pki/admin.csr" -CA "$WORKDIR/k8s/pki/ca.crt" -CAkey "$WORKDIR/k8s/pki/ca.key" -CAcreateserial -out "$WORKDIR/k8s/pki/admin.crt" -days 2 2>/dev/null
openssl genrsa -out "$WORKDIR/k8s/pki/sa.key" 2048 2>/dev/null
openssl rsa -in "$WORKDIR/k8s/pki/sa.key" -pubout -out "$WORKDIR/k8s/pki/sa.pub" 2>/dev/null
chmod 0644 "$WORKDIR/k8s/pki/"*

cat > "$WORKDIR/k8s/cfg/kubeconfig" <<EOF
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority: $WORKDIR/k8s/pki/ca.crt
    server: https://127.0.0.1:16443
  name: qa
contexts:
- context:
    cluster: qa
    user: admin
  name: qa
current-context: qa
users:
- name: admin
  user:
    client-certificate: $WORKDIR/k8s/pki/admin.crt
    client-key: $WORKDIR/k8s/pki/admin.key
EOF

cat > "$WORKDIR/k8s/cfg/encryption-config.yaml" <<'EOF'
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - identity: {}
EOF

podman run -d --name etcd-qa --network=host \
  registry.k8s.io/etcd:3.7.0-0 \
  etcd --name=etcd-qa \
    --listen-client-urls=http://127.0.0.1:12379 \
    --advertise-client-urls=http://127.0.0.1:12379 \
    --listen-peer-urls=http://127.0.0.1:12380 \
    --initial-advertise-peer-urls=http://127.0.0.1:12380 \
    --initial-cluster=etcd-qa=http://127.0.0.1:12380 \
    --data-dir=/tmp/etcd-data

for _ in $(seq 1 40); do
  if podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 endpoint health >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

podman run -d --name kube-apiserver-qa --network=host \
  -v "$WORKDIR/k8s/pki:/etc/k8s/pki:ro,Z" \
  -v "$WORKDIR/k8s/cfg:/etc/k8s/cfg:ro,Z" \
  -v "$WORKDIR/k8s/sock:/tmp/kleidi:Z" \
  registry.k8s.io/kube-apiserver:v1.37.0 \
  kube-apiserver \
    --etcd-servers=http://127.0.0.1:12379 \
    --secure-port=16443 \
    --bind-address=127.0.0.1 \
    --advertise-address=127.0.0.1 \
    --service-cluster-ip-range=10.96.0.0/16 \
    --client-ca-file=/etc/k8s/pki/ca.crt \
    --tls-cert-file=/etc/k8s/pki/apiserver.crt \
    --tls-private-key-file=/etc/k8s/pki/apiserver.key \
    --service-account-issuer=https://kubernetes.default.svc.cluster.local \
    --service-account-signing-key-file=/etc/k8s/pki/sa.key \
    --service-account-key-file=/etc/k8s/pki/sa.pub \
    --authorization-mode=RBAC \
    --endpoint-reconciler-type=none \
    --encryption-provider-config=/etc/k8s/cfg/encryption-config.yaml \
    --encryption-provider-config-automatic-reload=true

wait_for_url https://127.0.0.1:16443/readyz --cacert "$WORKDIR/k8s/pki/ca.crt" --cert "$WORKDIR/k8s/pki/admin.crt" --key "$WORKDIR/k8s/pki/admin.key"
K8S_READYZ="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get --raw /readyz)"
echo "K8s apiserver /readyz=$K8S_READYZ"

kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic prekleidi -n default --from-literal=mykey=mydata >/dev/null
ETCD_PRE_PLAIN="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/prekleidi | tr -dc '[:print:]')"
echo "$ETCD_PRE_PLAIN" | grep -q 'mydata'

kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" apply -f configuration/k8s/deploy/vault-sa.yaml >/dev/null
REVIEWER_JWT="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" -n kube-system create token kleidi-vault-auth --duration=2h)"
mkdir -p "$WORKDIR/k8s/sa-token"
kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" -n kube-system create token kleidi-vault-auth --audience=vault --duration=2h > "$WORKDIR/k8s/sa-token/token"
cp "$WORKDIR/k8s/pki/ca.crt" "$WORKDIR/k8s/sa-token/ca.crt"
chmod 0644 "$WORKDIR/k8s/sa-token/"*

podman run -d --name vault-k8s-qa --network=host \
  docker.io/hashicorp/vault:latest vault server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:18201
wait_for_url http://127.0.0.1:18201/v1/sys/health

podman cp "$WORKDIR/k8s/pki/ca.crt" vault-k8s-qa:/tmp/k8s-ca.crt
podman exec -i -e VAULT_ADDR=http://127.0.0.1:18201 -e VAULT_TOKEN=root vault-k8s-qa sh -c "
  vault secrets enable transit
  vault write -f transit/keys/kleidi
  vault policy write kleidi - <<'EOP'
path \"transit/encrypt/kleidi\" { capabilities = [\"update\"] }
path \"transit/decrypt/kleidi\" { capabilities = [\"update\"] }
path \"transit/keys/kleidi\"    { capabilities = [\"read\"] }
path \"auth/token/lookup-self\" { capabilities = [\"read\"] }
path \"auth/token/renew-self\"  { capabilities = [\"update\"] }
EOP
  vault auth enable kubernetes
  vault write auth/kubernetes/config token_reviewer_jwt=\"$REVIEWER_JWT\" kubernetes_host=\"https://127.0.0.1:16443\" kubernetes_ca_cert=@/tmp/k8s-ca.crt
  vault write auth/kubernetes/role/kleidi bound_service_account_names=kleidi-vault-auth bound_service_account_namespaces=kube-system policies=kleidi audience=vault ttl=24h
" >/dev/null

cat > "$WORKDIR/k8s/vault-cfg/config.json" <<'EOF'
{
  "namespace": "",
  "transitkey": "kleidi",
  "vaultrole": "kleidi",
  "address": "http://127.0.0.1:18201",
  "transitpath": "transit",
  "authmethod": "k8s",
  "authpath": "kubernetes"
}
EOF

podman run -d --name kleidi-k8s-vault-qa --network=host \
  --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/k8s/sa-token:/var/run/secrets/kubernetes.io/serviceaccount:ro,Z" \
  -v "$WORKDIR/k8s/vault-cfg:/opt/kleidi:ro,Z" \
  -v "$WORKDIR/k8s/sock:/tmp/kleidi:Z" \
  localhost/kleidi-kms-plugin:vault-qa \
  -provider=hvault -configfile=/opt/kleidi/config.json -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket -socket-mode=0600 -debugmode

K8S_SOCK="$WORKDIR/k8s/sock/kleidi-kms-plugin.socket"
wait_for_socket "$K8S_SOCK"

cat > "$WORKDIR/k8s/cfg/encryption-config.yaml" <<'EOF'
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - kms:
          apiVersion: v2
          name: kleidi-kms-plugin
          endpoint: unix:///tmp/kleidi/kleidi-kms-plugin.socket
          timeout: 5s
      - identity: {}
EOF

# Wait for automatic reload to encrypt new secrets with KMSv2 (K8s reload poll can take up to 60s)
RELOADED_VAULT=0
for i in $(seq 1 75); do
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-reload-$((i-1))" -n default >/dev/null 2>&1 || true
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic "probe-reload-$i" -n default --from-literal=p=ok >/dev/null
  PROBE_VAL="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get "/registry/secrets/default/probe-reload-$i" | tr -dc '[:print:]')"
  if echo "$PROBE_VAL" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'; then
    kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-reload-$i" -n default >/dev/null
    RELOADED_VAULT=1
    echo "Vault KMSv2 reload active after ${i}s"
    break
  fi
  sleep 1
done
[[ "$RELOADED_VAULT" -eq 1 ]]

kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic postkleidi -n default --from-literal=mykey=mydata >/dev/null
kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret prekleidi -n default -o json | kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" replace -f - >/dev/null

ETCD_POST_V1="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/postkleidi | tr -dc '[:print:]')"
ETCD_PRE_V1="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/prekleidi | tr -dc '[:print:]')"
echo "$ETCD_POST_V1" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'
echo "$ETCD_POST_V1" | grep -q 'vault:v1:'
! echo "$ETCD_POST_V1" | grep -q 'mydata'
echo "$ETCD_PRE_V1" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'
echo "$ETCD_PRE_V1" | grep -q 'vault:v1:'
! echo "$ETCD_PRE_V1" | grep -q 'mydata'

# Rotate Vault Transit key and wait for kube-apiserver Status poll (~60s max)
podman exec -e VAULT_ADDR=http://127.0.0.1:18201 -e VAULT_TOKEN=root vault-k8s-qa vault write -f transit/keys/kleidi/rotate >/dev/null
ROTATED_VAULT=0
for i in $(seq 1 45); do
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret prekleidi -n default -o json | kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" replace -f - >/dev/null
  ROT_VAL="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/prekleidi | tr -dc '[:print:]')"
  if echo "$ROT_VAL" | grep -q 'vault:v2:'; then
    ROTATED_VAULT=1
    echo "Vault KMSv2 rotation active after $((i*2))s"
    break
  fi
  sleep 2
done
[[ "$ROTATED_VAULT" -eq 1 ]]
ETCD_PRE_V2="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/prekleidi | tr -dc '[:print:]')"
echo "$ETCD_PRE_V2" | grep -q 'vault:v2:'

K8S_VAULT_PRE_DEC="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret prekleidi -o jsonpath='{.data.mykey}' | base64 -d)"
K8S_VAULT_POST_DEC="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret postkleidi -o jsonpath='{.data.mykey}' | base64 -d)"
[[ "$K8S_VAULT_PRE_DEC" == "mydata" ]]
[[ "$K8S_VAULT_POST_DEC" == "mydata" ]]

podman stop -t 5 kleidi-k8s-vault-qa >/dev/null
K8S_VAULT_EXIT="$(podman inspect -f '{{.State.ExitCode}}' kleidi-k8s-vault-qa)"
podman rm -f kleidi-k8s-vault-qa vault-k8s-qa >/dev/null
[[ "$K8S_VAULT_EXIT" == "0" ]]

echo "==> [Phase 5] Real Kubernetes + etcd + SoftHSM & CLI Validation"
cat > "$WORKDIR/k8s/cfg/encryption-config.yaml" <<'EOF'
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - identity: {}
EOF

RELOADED_ID=0
for i in $(seq 1 75); do
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-id-$((i-1))" -n default >/dev/null 2>&1 || true
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic "probe-id-$i" -n default --from-literal=p=mydata-probe >/dev/null
  ID_VAL="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get "/registry/secrets/default/probe-id-$i" | tr -dc '[:print:]')"
  if echo "$ID_VAL" | grep -q 'mydata-probe'; then
    kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-id-$i" -n default >/dev/null
    RELOADED_ID=1
    echo "Identity reload active after ${i}s"
    break
  fi
  sleep 1
done
[[ "$RELOADED_ID" -eq 1 ]]

kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic pre-softhsm -n default --from-literal=mykey=mydata >/dev/null
HSM_PRE_PLAIN="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/pre-softhsm | tr -dc '[:print:]')"
echo "$HSM_PRE_PLAIN" | grep -q 'mydata'

podman run -d --name kleidi-k8s-softhsm-qa --network=host \
  --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/hsm/tokens:/var/lib/softhsm/tokens:Z" \
  -v "$WORKDIR/hsm/cfg:/opt/kleidi:ro,Z" \
  -v "$WORKDIR/k8s/sock:/tmp/kleidi:Z" \
  localhost/kleidi-kms-plugin:hsm-qa \
  -provider=softhsm -configfile=/opt/kleidi/config.json -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket -socket-mode=0600 -debugmode
wait_for_socket "$K8S_SOCK"

cat > "$WORKDIR/k8s/cfg/encryption-config.yaml" <<'EOF'
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - kms:
          apiVersion: v2
          name: kleidi-kms-plugin
          endpoint: unix:///tmp/kleidi/kleidi-kms-plugin.socket
          timeout: 5s
      - identity: {}
EOF

RELOADED_HSM=0
for i in $(seq 1 75); do
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-hsm-$((i-1))" -n default >/dev/null 2>&1 || true
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic "probe-hsm-$i" -n default --from-literal=p=ok >/dev/null
  HSM_PROBE="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get "/registry/secrets/default/probe-hsm-$i" | tr -dc '[:print:]')"
  if echo "$HSM_PROBE" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'; then
    kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-hsm-$i" -n default >/dev/null
    RELOADED_HSM=1
    echo "SoftHSM KMSv2 reload active after ${i}s"
    break
  fi
  sleep 1
done
[[ "$RELOADED_HSM" -eq 1 ]]

kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic post-softhsm -n default --from-literal=mykey=mydata >/dev/null
kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret pre-softhsm -n default -o json | kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" replace -f - >/dev/null

ETCD_HSM_POST="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/post-softhsm | tr -dc '[:print:]')"
ETCD_HSM_PRE="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/pre-softhsm | tr -dc '[:print:]')"
echo "$ETCD_HSM_POST" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'
! echo "$ETCD_HSM_POST" | grep -q 'mydata'
echo "$ETCD_HSM_PRE" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'
! echo "$ETCD_HSM_PRE" | grep -q 'mydata'

K8S_HSM_PRE_DEC="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret pre-softhsm -o jsonpath='{.data.mykey}' | base64 -d)"
K8S_HSM_POST_DEC="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret post-softhsm -o jsonpath='{.data.mykey}' | base64 -d)"
[[ "$K8S_HSM_PRE_DEC" == "mydata" ]]
[[ "$K8S_HSM_POST_DEC" == "mydata" ]]

podman stop -t 5 kleidi-k8s-softhsm-qa >/dev/null
K8S_HSM_EXIT="$(podman inspect -f '{{.State.ExitCode}}' kleidi-k8s-softhsm-qa)"
[[ "$K8S_HSM_EXIT" == "0" ]]

echo "==> [Phase 6] TPM 2.0 (swtpm) KMSv2 E2E, HA Duplicate/Import, DR Escrow & Kubernetes Encryption"
command -v swtpm >/dev/null 2>&1
mkdir -p "$WORKDIR/tpm2/node1/state" "$WORKDIR/tpm2/node1/keys" \
         "$WORKDIR/tpm2/node2/state" "$WORKDIR/tpm2/node2/keys" \
         "$WORKDIR/tpm2/dr/state" "$WORKDIR/tpm2/dr/keys" \
         "$WORKDIR/tpm2/bundles"

start_swtpm_node() {
  local name="$1"
  local base="$WORKDIR/tpm2/$name"
  swtpm socket --tpm2 \
    --tpmstate "dir=$base/state" \
    --server "type=unixio,path=$base/swtpm.sock" \
    --ctrl "type=unixio,path=$base/swtpm-ctrl.sock" \
    --flags not-need-init,startup-clear \
    >"$base/swtpm.log" 2>&1 &
  SWTPM_CTRLS+=("$base/swtpm-ctrl.sock")
  wait_for_socket "$base/swtpm.sock"
  wait_for_socket "$base/swtpm-ctrl.sock"
  cat > "$WORKDIR/tpm2/${name}.json" <<EOFCFG
{
  "device": "unix://$base/swtpm.sock",
  "keyDir": "$base/keys",
  "srkHandle": "0x81000001",
  "autoInit": true
}
EOFCFG
}

start_swtpm_node node1
start_swtpm_node node2
start_swtpm_node dr

TPM2_INIT_OUT="$("$KLEIDI_BIN" tpm init -configfile="$WORKDIR/tpm2/node1.json")"
echo "$TPM2_INIT_OUT"
TPM2_KEY_V1="$(echo "$TPM2_INIT_OUT" | sed -n 's/.*activeKeyID=\([^ ]*\).*/\1/p')"
[[ -n "$TPM2_KEY_V1" ]]

"$KLEIDI_BIN" tpm export-srk -configfile="$WORKDIR/tpm2/node2.json" -out="$WORKDIR/tpm2/bundles/node2-srk.json"
"$KLEIDI_BIN" tpm wrap-for-node -configfile="$WORKDIR/tpm2/node1.json" -target-srk="$WORKDIR/tpm2/bundles/node2-srk.json" -out="$WORKDIR/tpm2/bundles/node2-dup.json"
TPM2_IMPORT_OUT="$("$KLEIDI_BIN" tpm import-bundle -configfile="$WORKDIR/tpm2/node2.json" -in="$WORKDIR/tpm2/bundles/node2-dup.json")"
echo "$TPM2_IMPORT_OUT"

KLEIDI_ESCROW_PASSPHRASE="qa-dr-escrow-passphrase" "$KLEIDI_BIN" tpm escrow-export -configfile="$WORKDIR/tpm2/node1.json" -out="$WORKDIR/tpm2/bundles/escrow-v1.json"
TPM2_ESCROW_OUT="$(KLEIDI_ESCROW_PASSPHRASE="qa-dr-escrow-passphrase" "$KLEIDI_BIN" tpm escrow-recover -configfile="$WORKDIR/tpm2/dr.json" -in="$WORKDIR/tpm2/bundles/escrow-v1.json")"
echo "$TPM2_ESCROW_OUT"

TPM2_ROT_OUT="$("$KLEIDI_BIN" tpm rotate -configfile="$WORKDIR/tpm2/node1.json")"
echo "$TPM2_ROT_OUT"
TPM2_KEY_V2="$(echo "$TPM2_ROT_OUT" | sed -n 's/.*activeKeyID=\([^ ]*\).*/\1/p')"
[[ -n "$TPM2_KEY_V2" && "$TPM2_KEY_V2" != "$TPM2_KEY_V1" ]]

"$KLEIDI_BIN" -provider=tpm2 -configfile="$WORKDIR/tpm2/node1.json" -listen="unix://$K8S_SOCK" -socket-mode=0600 -metrics-addr=127.0.0.1:19093 -debugmode >"$WORKDIR/tpm2/kleidi-tpm2.log" 2>&1 &
TPM2_PID=$!
HOST_PIDS+=("$TPM2_PID")
wait_for_socket "$K8S_SOCK"
TPM2_SOCK_MODE="$(stat -c '%a' "$K8S_SOCK")"
[[ "$TPM2_SOCK_MODE" == "600" ]]

TPM2_FULL_OUT="$("$KMSCLIENT" -socket="$K8S_SOCK" -mode=full)"
echo "$TPM2_FULL_OUT"
"$KMSCLIENT" -socket="$K8S_SOCK" -mode=encrypt -plaintext="tpm2-ha-dr-secret" -out="$WORKDIR/tpm2/bundles/v2-ct.json"

TPM2_METRICS_OUT="$(curl -sf http://127.0.0.1:19093/metrics)"
TPM2_HEALTHZ_OUT="$(curl -sf http://127.0.0.1:19093/healthz | tr -d '\n')"
echo "$TPM2_METRICS_OUT" | grep -q 'kleidi_kms_provider_healthy{provider="tpm2"} 1'
echo "$TPM2_METRICS_OUT" | grep -q 'kleidi_kms_requests_total'
[[ "$TPM2_HEALTHZ_OUT" == "ok" ]]

# Verify node1 active key also decrypts on node2 after HA duplicate+import of v2, and v1 decrypts on dr
"$KLEIDI_BIN" tpm wrap-for-node -configfile="$WORKDIR/tpm2/node1.json" -target-srk="$WORKDIR/tpm2/bundles/node2-srk.json" -key-id="$TPM2_KEY_V2" -out="$WORKDIR/tpm2/bundles/node2-dup-v2.json"
"$KLEIDI_BIN" tpm import-bundle -configfile="$WORKDIR/tpm2/node2.json" -in="$WORKDIR/tpm2/bundles/node2-dup-v2.json"

# Switch kube-apiserver to TPM2 socket while kleidi tpm2 is running
cat > "$WORKDIR/k8s/cfg/encryption-config.yaml" <<'EOF'
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - kms:
          apiVersion: v2
          name: kleidi-kms-plugin
          endpoint: unix:///tmp/kleidi/kleidi-kms-plugin.socket
          timeout: 6s
      - identity: {}
EOF

RELOADED_TPM2=0
for i in $(seq 1 75); do
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-tpm2-$((i-1))" -n default >/dev/null 2>&1 || true
  kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic "probe-tpm2-$i" -n default --from-literal=p=ok >/dev/null
  TPM2_PROBE="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get "/registry/secrets/default/probe-tpm2-$i" | tr -dc '[:print:]')"
  if echo "$TPM2_PROBE" | grep -q "$TPM2_KEY_V2"; then
    kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" delete secret "probe-tpm2-$i" -n default >/dev/null
    RELOADED_TPM2=1
    echo "TPM2 KMSv2 active in kube-apiserver after ${i}s"
    break
  fi
  sleep 1
done
[[ "$RELOADED_TPM2" -eq 1 ]]

kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" create secret generic post-tpm2 -n default --from-literal=mykey=mydata >/dev/null
ETCD_TPM2_POST="$(podman exec etcd-qa etcdctl --endpoints=http://127.0.0.1:12379 get /registry/secrets/default/post-tpm2 | tr -dc '[:print:]')"
echo "$ETCD_TPM2_POST" | grep -q 'k8s:enc:kms:v2:kleidi-kms-plugin:'
echo "$ETCD_TPM2_POST" | grep -q "$TPM2_KEY_V2"
! echo "$ETCD_TPM2_POST" | grep -q 'mydata'
K8S_TPM2_POST_DEC="$(kubectl --kubeconfig="$WORKDIR/k8s/cfg/kubeconfig" get secret post-tpm2 -o jsonpath='{.data.mykey}' | base64 -d)"
[[ "$K8S_TPM2_POST_DEC" == "mydata" ]]

kill -TERM "$TPM2_PID"
set +e
wait "$TPM2_PID"
K8S_TPM2_EXIT=$?
set -e
HOST_PIDS=()
[[ "$K8S_TPM2_EXIT" == "0" ]]

# CLI flag negative validation
run_cli_expect_fail() {
  set +e
  local out
  out="$("$KLEIDI_BIN" "$@" 2>&1)"
  local rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "Expected CLI failure for args: $*" >&2
    return 1
  fi
  if echo "$out" | grep -qE 'panic:|SIGSEGV'; then
    echo "Unexpected panic in CLI output: $out" >&2
    return 1
  fi
  echo "rc=$rc args=($*) msg=$(echo "$out" | tail -n 1)"
}

CLI_BAD_URL="$(run_cli_expect_fail -listen=://bad-url)"
CLI_HTTP="$(run_cli_expect_fail -listen=http://127.0.0.1:8080)"
CLI_BAD_MODE="$(run_cli_expect_fail -socket-mode=0777)"
CLI_BAD_PROV="$(run_cli_expect_fail -provider=invalid)"
CLI_TPM="$(run_cli_expect_fail -provider=tpm -configfile=/nonexistent/tpm.json)"

echo "==> [Phase 7] Hardened Pure-Go Container (TPM 2.0), sd_notify, init-softhsm.sh & .deb/.rpm/.tar.gz Packaging"
mkdir -p "$WORKDIR/phase7/tpm-keys" "$WORKDIR/phase7/tpm-sock" "$WORKDIR/phase7/swtpm" "$WORKDIR/phase7/swtpm-run" "$WORKDIR/phase7/hsm-tokens" "$WORKDIR/phase7/hsm-cfg"
swtpm socket --tpm2 \
  --tpmstate "dir=$WORKDIR/phase7/swtpm" \
  --server "type=unixio,path=$WORKDIR/phase7/swtpm-run/swtpm.sock" \
  --ctrl "type=unixio,path=$WORKDIR/phase7/swtpm-ctrl.sock" \
  --flags not-need-init,startup-clear \
  >"$WORKDIR/phase7/swtpm.log" 2>&1 &
SWTPM_CTRLS+=("$WORKDIR/phase7/swtpm-ctrl.sock")
wait_for_socket "$WORKDIR/phase7/swtpm-run/swtpm.sock"
wait_for_socket "$WORKDIR/phase7/swtpm-ctrl.sock"

cat > "$WORKDIR/phase7/tpm-config.json" <<'EOF'
{
  "device": "unix:///tpm/swtpm.sock",
  "keyDir": "/var/lib/kleidi/tpm2/keys",
  "srkHandle": "0x81000001",
  "autoInit": true
}
EOF
cat > "$WORKDIR/phase7/tpm-host.json" <<EOF
{
  "device": "unix://$WORKDIR/phase7/swtpm-run/swtpm.sock",
  "keyDir": "$WORKDIR/phase7/tpm-keys",
  "srkHandle": "0x81000001",
  "autoInit": true
}
EOF

podman run -d --name kleidi-pure-tpm2-qa --network=host \
  --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/phase7/swtpm-run:/tpm:Z" \
  -v "$WORKDIR/phase7/tpm-keys:/var/lib/kleidi/tpm2/keys:Z" \
  -v "$WORKDIR/phase7/tpm-config.json:/opt/kleidi/config.json:ro,Z" \
  -v "$WORKDIR/phase7/tpm-sock:/tmp/kleidi:Z" \
  localhost/kleidi-kms-plugin:pure-qa \
  -provider=tpm2 -configfile=/opt/kleidi/config.json -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket -socket-mode=0600 -metrics-addr=127.0.0.1:19094 -debugmode

PURE_TPM_SOCK="$WORKDIR/phase7/tpm-sock/kleidi-kms-plugin.socket"
wait_for_socket "$PURE_TPM_SOCK"
PURE_TPM_FULL="$("$KMSCLIENT" -socket="$PURE_TPM_SOCK" -mode=full)"
echo "$PURE_TPM_FULL"
PURE_TPM_HEALTHZ="$(curl -sf http://127.0.0.1:19094/healthz | tr -d '\n')"
[[ "$PURE_TPM_HEALTHZ" == "ok" ]]
curl -sf http://127.0.0.1:19094/metrics | grep -q 'kleidi_kms_provider_healthy{provider="tpm2"} 1'
podman stop -t 5 kleidi-pure-tpm2-qa >/dev/null
PURE_TPM_EXIT="$(podman inspect -f '{{.State.ExitCode}}' kleidi-pure-tpm2-qa)"
podman rm kleidi-pure-tpm2-qa >/dev/null
[[ "$PURE_TPM_EXIT" == "0" ]]

# Pure-Go binary rejects softhsm cleanly without panic (run inside function so ERR trap does not trip)
run_pure_nocgo_expect_fail() {
  set +e
  local out
  out="$("$KLEIDI_PURE_BIN" "$@" 2>&1)"
  local rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "Expected pure-Go binary to reject softhsm, but exited 0" >&2
    return 1
  fi
  echo "$out" | grep -q 'CGO-enabled' || {
    echo "Expected CGO-enabled guidance in output, got: $out" >&2
    return 1
  }
  echo "$out"
}
CLI_PURE_NOCGO="$(run_pure_nocgo_expect_fail -provider=softhsm -configfile="$WORKDIR/phase7/tpm-host.json")"

# Verify sd_notify READY=1 and STOPPING=1 with a real AF_UNIX SOCK_DGRAM listener
SD_SOCK="$WORKDIR/phase7/sd-notify.sock"
python3 - "$SD_SOCK" "$KLEIDI_PURE_BIN" "$WORKDIR/phase7/tpm-host.json" "$WORKDIR/phase7/sd-kms.socket" "$WORKDIR/phase7/sd-out.txt" <<'PYEOF'
import os, socket, subprocess, sys, time

sd_sock, bin_path, cfg_path, kms_sock, out_path = sys.argv[1:6]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
srv.bind(sd_sock)
srv.settimeout(10.0)

env = os.environ.copy()
env["NOTIFY_SOCKET"] = sd_sock
proc = subprocess.Popen([
    bin_path,
    "-provider=tpm2",
    f"-configfile={cfg_path}",
    f"-listen=unix://{kms_sock}",
    "-socket-mode=0600",
], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

events = []
try:
    events.append(srv.recv(256).decode())
    assert events[0] == "READY=1", f"expected READY=1, got {events}"
    proc.terminate()
    events.append(srv.recv(256).decode())
    assert events[1] == "STOPPING=1", f"expected STOPPING=1, got {events}"
    rc = proc.wait(timeout=10)
    assert rc == 0, f"expected clean exit 0, got {rc}"
finally:
    srv.close()
    if proc.poll() is None:
        proc.kill()

with open(out_path, "w") as f:
    f.write(" ".join(events) + "\n")
PYEOF
SD_NOTIFY_EVENTS="$(cat "$WORKDIR/phase7/sd-out.txt" | tr -d '\n')"
echo "sd_notify events: $SD_NOTIFY_EVENTS"

# Verify non-root init-softhsm.sh container initialization and idempotent skip
cat > "$WORKDIR/phase7/hsm-cfg/config.json" <<'EOF'
{
  "tokenLabel": "kleidi-init-qa",
  "pin": "5678",
  "path": "/usr/lib64/softhsm/libsofthsm.so"
}
EOF
INIT_FIRST_OUT="$(podman run --rm --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/phase7/hsm-tokens:/var/lib/softhsm/tokens:Z" \
  -v "$WORKDIR/phase7/hsm-cfg/config.json:/opt/kleidi/config.json:ro,Z" \
  localhost/kleidi-kms-init:hsm-qa /opt/kleidi/config.json)"
echo "$INIT_FIRST_OUT" | grep -q 'kleidi-kms-plugin'
INIT_SECOND_OUT="$(podman run --rm --userns=keep-id:uid=65532,gid=65532 \
  -v "$WORKDIR/phase7/hsm-tokens:/var/lib/softhsm/tokens:Z" \
  -v "$WORKDIR/phase7/hsm-cfg/config.json:/opt/kleidi/config.json:ro,Z" \
  localhost/kleidi-kms-init:hsm-qa /opt/kleidi/config.json)"
echo "$INIT_SECOND_OUT" | grep -q 'skipping'

# Verify .deb, .rpm, and immutable-OS .tar.gz packaging
OUT_DIR="$WORKDIR/pkg-dist" VERSION="2.0.0-rc.${COMMIT_SHORT}" ARCHS="amd64 arm64" ./scripts/build-packages.sh
(cd "$WORKDIR/pkg-dist" && sha256sum -c SHA256SUMS)
DEB_PATH="$(ls "$WORKDIR/pkg-dist"/kleidi_*_linux_amd64.deb | head -n 1)"
RPM_PATH="$(ls "$WORKDIR/pkg-dist"/kleidi_*_linux_amd64.rpm | head -n 1)"
TGZ_PATH="$(ls "$WORKDIR/pkg-dist"/kleidi_*_linux_amd64.tar.gz | head -n 1)"
[[ -s "$DEB_PATH" && -s "$RPM_PATH" && -s "$TGZ_PATH" ]]
DEB_CONTENTS="$(dpkg-deb -c "$DEB_PATH")"
echo "$DEB_CONTENTS" | grep -q './usr/bin/kleidi-kms-plugin'
echo "$DEB_CONTENTS" | grep -q './usr/lib/systemd/system/kleidi.service'
echo "$DEB_CONTENTS" | grep -q './usr/lib/sysusers.d/kleidi.conf'
echo "$DEB_CONTENTS" | grep -q './usr/lib/tmpfiles.d/kleidi.conf'
echo "$DEB_CONTENTS" | grep -q './usr/libexec/kleidi/init-softhsm.sh'
PKG_LS_SUMMARY="$(ls -lh "$WORKDIR/pkg-dist" | grep 'kleidi_' | awk '{print $9 " (" $5 ")"}' | paste -sd ', ' -)"
[[ ! -e "$ROOT_DIR/dist" ]]

echo "==> [Phase 8] Standalone Linux (kleidi.crypto.v1), CLI encrypt/decrypt/status, Dual Mode, Vault AppRole & Dynamic Cert Reload"
mkdir -p "$WORKDIR/phase8/tls" "$WORKDIR/phase8/cfg"
chmod 0777 "$WORKDIR/phase8" "$WORKDIR/phase8/tls" "$WORKDIR/phase8/cfg"

# Binary payload for standalone daemon & direct CLI round-trip
printf '\x00\x01\xfe\xffkleidi-v2-standalone-payload' > "$WORKDIR/phase8/secret.bin"

"$KLEIDI_PURE_BIN" -mode=standalone -provider=tpm2 -configfile="$WORKDIR/phase7/tpm-host.json" \
  -listen="unix://$WORKDIR/phase8/standalone.sock" -socket-mode=0600 \
  >"$WORKDIR/phase8/standalone-tpm.log" 2>&1 &
P8_TPM_PID=$!
HOST_PIDS+=("$P8_TPM_PID")
wait_for_socket "$WORKDIR/phase8/standalone.sock"

P8_TPM_STATUS="$("$KLEIDI_PURE_BIN" status -socket="$WORKDIR/phase8/standalone.sock")"
echo "$P8_TPM_STATUS" | grep -q 'provider=tpm2'
echo "$P8_TPM_STATUS" | grep -q 'healthz=ok'

"$KLEIDI_PURE_BIN" encrypt -socket="$WORKDIR/phase8/standalone.sock" \
  -in="$WORKDIR/phase8/secret.bin" -out="$WORKDIR/phase8/secret.enc.json"
[[ "$(stat -c '%a' "$WORKDIR/phase8/secret.enc.json")" == "600" ]]

"$KLEIDI_PURE_BIN" decrypt -socket="$WORKDIR/phase8/standalone.sock" \
  -in="$WORKDIR/phase8/secret.enc.json" -out="$WORKDIR/phase8/secret.dec.bin"
cmp -s "$WORKDIR/phase8/secret.bin" "$WORKDIR/phase8/secret.dec.bin"

kill -TERM "$P8_TPM_PID"
set +e; wait "$P8_TPM_PID"; P8_TPM_EXIT=$?; set -e
HOST_PIDS=()
[[ "$P8_TPM_EXIT" == "0" ]]

# Direct provider mode (-provider without daemon) must decrypt the daemon's envelope cleanly
"$KLEIDI_PURE_BIN" decrypt -provider=tpm2 -configfile="$WORKDIR/phase7/tpm-host.json" \
  -in="$WORKDIR/phase8/secret.enc.json" -out="$WORKDIR/phase8/direct.dec.bin"
cmp -s "$WORKDIR/phase8/secret.bin" "$WORKDIR/phase8/direct.dec.bin"

# Dual mode (-mode=both) serves KMSv2 and kleidi.crypto.v1 on the same Unix socket
"$KLEIDI_PURE_BIN" -mode=both -provider=tpm2 -configfile="$WORKDIR/phase7/tpm-host.json" \
  -listen="unix://$WORKDIR/phase8/both.sock" -socket-mode=0600 \
  >"$WORKDIR/phase8/both.log" 2>&1 &
P8_BOTH_PID=$!
HOST_PIDS+=("$P8_BOTH_PID")
wait_for_socket "$WORKDIR/phase8/both.sock"

P8_BOTH_KMS="$("$KMSCLIENT" -socket="$WORKDIR/phase8/both.sock" -mode=status)"
echo "$P8_BOTH_KMS" | grep -q 'healthz=ok'
"$KLEIDI_PURE_BIN" decrypt -socket="$WORKDIR/phase8/both.sock" \
  -in="$WORKDIR/phase8/secret.enc.json" -out="$WORKDIR/phase8/both.dec.bin"
cmp -s "$WORKDIR/phase8/secret.bin" "$WORKDIR/phase8/both.dec.bin"

kill -TERM "$P8_BOTH_PID"
set +e; wait "$P8_BOTH_PID"; P8_BOTH_EXIT=$?; set -e
HOST_PIDS=()
[[ "$P8_BOTH_EXIT" == "0" ]]

# Vault AppRole + Dynamic TLS client cert reload E2E against real HashiCorp Vault container
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORKDIR/phase8/tls/ca.key" -out "$WORKDIR/phase8/tls/ca.crt" -days 2 -subj "/CN=kleidi-p8-ca" 2>/dev/null
cat > "$WORKDIR/phase8/tls/ext.cnf" <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth,clientAuth
EOF
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/phase8/tls/server.key" -out "$WORKDIR/phase8/tls/server.csr" -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$WORKDIR/phase8/tls/server.csr" -CA "$WORKDIR/phase8/tls/ca.crt" -CAkey "$WORKDIR/phase8/tls/ca.key" -CAcreateserial -out "$WORKDIR/phase8/tls/server.crt" -days 2 -extfile "$WORKDIR/phase8/tls/ext.cnf" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/phase8/tls/client1.key" -out "$WORKDIR/phase8/tls/client1.csr" -subj "/CN=kleidi-v1" 2>/dev/null
openssl x509 -req -in "$WORKDIR/phase8/tls/client1.csr" -CA "$WORKDIR/phase8/tls/ca.crt" -CAkey "$WORKDIR/phase8/tls/ca.key" -CAcreateserial -out "$WORKDIR/phase8/tls/client1.crt" -days 2 -extfile "$WORKDIR/phase8/tls/ext.cnf" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$WORKDIR/phase8/tls/client2.key" -out "$WORKDIR/phase8/tls/client2.csr" -subj "/CN=kleidi-v2" 2>/dev/null
openssl x509 -req -in "$WORKDIR/phase8/tls/client2.csr" -CA "$WORKDIR/phase8/tls/ca.crt" -CAkey "$WORKDIR/phase8/tls/ca.key" -CAcreateserial -out "$WORKDIR/phase8/tls/client2.crt" -days 2 -extfile "$WORKDIR/phase8/tls/ext.cnf" 2>/dev/null
chmod 0644 "$WORKDIR/phase8/tls/"*

cat > "$WORKDIR/phase8/cfg/vault.hcl" <<'EOF'
storage "inmem" {}
listener "tcp" {
  address                        = "127.0.0.1:18202"
  tls_cert_file                  = "/vault/tls/server.crt"
  tls_key_file                   = "/vault/tls/server.key"
  tls_client_ca_file             = "/vault/tls/ca.crt"
}
disable_mlock = true
EOF

podman run -d --name vault-phase8-qa --network=host \
  -v "$WORKDIR/phase8/tls:/vault/tls:ro,Z" \
  -v "$WORKDIR/phase8/cfg:/vault/cfg:ro,Z" \
  docker.io/hashicorp/vault:latest vault server -config=/vault/cfg/vault.hcl

for _ in $(seq 1 40); do
  if curl -sk --cacert "$WORKDIR/phase8/tls/ca.crt" https://127.0.0.1:18202/v1/sys/seal-status >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

P8_INIT_JSON="$(podman exec -e VAULT_ADDR=https://127.0.0.1:18202 -e VAULT_CACERT=/vault/tls/ca.crt vault-phase8-qa vault operator init -key-shares=1 -key-threshold=1 -format=json)"
P8_UNSEAL="$(echo "$P8_INIT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["unseal_keys_b64"][0])')"
P8_TOKEN="$(echo "$P8_INIT_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["root_token"])')"
podman exec -e VAULT_ADDR=https://127.0.0.1:18202 -e VAULT_CACERT=/vault/tls/ca.crt vault-phase8-qa vault operator unseal "$P8_UNSEAL" >/dev/null

podman exec -i -e VAULT_ADDR=https://127.0.0.1:18202 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TOKEN="$P8_TOKEN" vault-phase8-qa sh -c '
  vault secrets enable transit
  vault write -f transit/keys/kleidi
  vault policy write kleidi - <<EOP
path "transit/encrypt/kleidi" { capabilities = ["update"] }
path "transit/decrypt/kleidi" { capabilities = ["update"] }
path "transit/keys/kleidi"    { capabilities = ["read"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self"  { capabilities = ["update"] }
EOP
  vault auth enable approle
  vault write auth/approle/role/kleidi-app token_policies=kleidi token_ttl=60s token_max_ttl=120s
  vault auth enable -path=certauth cert
  vault write auth/certauth/certs/kleidi display_name=kleidi certificate=@/vault/tls/ca.crt token_policies=kleidi token_ttl=60s token_max_ttl=120s
' >/dev/null

podman exec -e VAULT_ADDR=https://127.0.0.1:18202 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TOKEN="$P8_TOKEN" \
  vault-phase8-qa vault read -field=role_id auth/approle/role/kleidi-app/role-id > "$WORKDIR/phase8/role_id"
podman exec -e VAULT_ADDR=https://127.0.0.1:18202 -e VAULT_CACERT=/vault/tls/ca.crt -e VAULT_TOKEN="$P8_TOKEN" \
  vault-phase8-qa vault write -f -field=secret_id auth/approle/role/kleidi-app/secret-id > "$WORKDIR/phase8/secret_id"
chmod 0600 "$WORKDIR/phase8/role_id" "$WORKDIR/phase8/secret_id"

cat > "$WORKDIR/phase8/cfg/approle.json" <<EOF
{
  "transitkey": "kleidi",
  "address": "https://127.0.0.1:18202",
  "transitpath": "transit",
  "authmethod": "approle",
  "authpath": "approle",
  "caCert": "$WORKDIR/phase8/tls/ca.crt",
  "appRoleRoleIdFile": "$WORKDIR/phase8/role_id",
  "appRoleSecretIdFile": "$WORKDIR/phase8/secret_id"
}
EOF

"$KLEIDI_PURE_BIN" -mode=standalone -provider=hvault -configfile="$WORKDIR/phase8/cfg/approle.json" \
  -listen="unix://$WORKDIR/phase8/approle.sock" -socket-mode=0600 \
  >"$WORKDIR/phase8/approle.log" 2>&1 &
P8_APPROLE_PID=$!
HOST_PIDS+=("$P8_APPROLE_PID")
wait_for_socket "$WORKDIR/phase8/approle.sock"

P8_APPROLE_STATUS="$("$KLEIDI_PURE_BIN" status -socket="$WORKDIR/phase8/approle.sock")"
echo "$P8_APPROLE_STATUS" | grep -q 'provider=hvault'
echo "$P8_APPROLE_STATUS" | grep -q 'healthz=ok'
"$KLEIDI_PURE_BIN" encrypt -socket="$WORKDIR/phase8/approle.sock" \
  -in="$WORKDIR/phase8/secret.bin" -out="$WORKDIR/phase8/approle.enc.json"
"$KLEIDI_PURE_BIN" decrypt -socket="$WORKDIR/phase8/approle.sock" \
  -in="$WORKDIR/phase8/approle.enc.json" -out="$WORKDIR/phase8/approle.dec.bin"
cmp -s "$WORKDIR/phase8/secret.bin" "$WORKDIR/phase8/approle.dec.bin"

kill -TERM "$P8_APPROLE_PID"
set +e; wait "$P8_APPROLE_PID"; P8_APPROLE_EXIT=$?; set -e
HOST_PIDS=()
[[ "$P8_APPROLE_EXIT" == "0" ]]

# Dynamic TLS client certificate reload without restart
cp "$WORKDIR/phase8/tls/client1.crt" "$WORKDIR/phase8/tls/active.crt"
cp "$WORKDIR/phase8/tls/client1.key" "$WORKDIR/phase8/tls/active.key"
chmod 0600 "$WORKDIR/phase8/tls/active.crt" "$WORKDIR/phase8/tls/active.key"

cat > "$WORKDIR/phase8/cfg/cert-reload.json" <<EOF
{
  "transitkey": "kleidi",
  "vaultrole": "kleidi",
  "address": "https://127.0.0.1:18202",
  "transitpath": "transit",
  "authmethod": "cert",
  "authpath": "certauth",
  "caCert": "$WORKDIR/phase8/tls/ca.crt",
  "clientCert": "$WORKDIR/phase8/tls/active.crt",
  "clientKey": "$WORKDIR/phase8/tls/active.key"
}
EOF

"$KLEIDI_PURE_BIN" -mode=standalone -provider=hvault -configfile="$WORKDIR/phase8/cfg/cert-reload.json" \
  -listen="unix://$WORKDIR/phase8/cert-reload.sock" -socket-mode=0600 \
  >"$WORKDIR/phase8/cert-reload.log" 2>&1 &
P8_CERT_PID=$!
HOST_PIDS+=("$P8_CERT_PID")
wait_for_socket "$WORKDIR/phase8/cert-reload.sock"

"$KLEIDI_PURE_BIN" encrypt -socket="$WORKDIR/phase8/cert-reload.sock" \
  -in="$WORKDIR/phase8/secret.bin" -out="$WORKDIR/phase8/cert1.enc.json"

cp "$WORKDIR/phase8/tls/client2.crt" "$WORKDIR/phase8/tls/active.crt"
cp "$WORKDIR/phase8/tls/client2.key" "$WORKDIR/phase8/tls/active.key"
python3 - "$WORKDIR/phase8/tls/active.crt" "$WORKDIR/phase8/tls/active.key" <<'PYEOF'
import os, sys, time
t = time.time() + 2
for p in sys.argv[1:]:
    os.utime(p, (t, t))
PYEOF

P8_CERT_STATUS="$("$KLEIDI_PURE_BIN" status -socket="$WORKDIR/phase8/cert-reload.sock")"
echo "$P8_CERT_STATUS" | grep -q 'healthz=ok'
"$KLEIDI_PURE_BIN" decrypt -socket="$WORKDIR/phase8/cert-reload.sock" \
  -in="$WORKDIR/phase8/cert1.enc.json" -out="$WORKDIR/phase8/cert1.dec.bin"
cmp -s "$WORKDIR/phase8/secret.bin" "$WORKDIR/phase8/cert1.dec.bin"
grep -q 'Reloaded Vault TLS client certificate' "$WORKDIR/phase8/cert-reload.log"

kill -TERM "$P8_CERT_PID"
set +e; wait "$P8_CERT_PID"; P8_CERT_EXIT=$?; set -e
HOST_PIDS=()
[[ "$P8_CERT_EXIT" == "0" ]]
podman rm -f vault-phase8-qa >/dev/null

# Cleanup before final verification checks
cleanup_containers
for img in "${TEMP_IMAGES[@]}"; do
  podman rmi -f "$img" >/dev/null 2>&1 || true
done

REMAINING_QA="$(podman ps -a --filter name=qa --format '{{.Names}}')"
REMAINING_IMGS="$(podman images --format '{{.Repository}}:{{.Tag}}' | grep -E 'kleidi-kms.*qa' || true)"
[[ -z "$REMAINING_QA" ]]
[[ -z "$REMAINING_IMGS" ]]

cat > "$REPORT_FILE" <<EOF
# End-to-End QA Report — \`${COMMIT_SHORT}\`

- **Commit:** \`${COMMIT_FULL}\` (\`${COMMIT_SHORT}\`)
- **Branch:** \`${BRANCH}\`
- **Date:** ${QA_DATE}
- **Harness:** [scripts/qa/run-e2e-qa.sh](../../scripts/qa/run-e2e-qa.sh) & [scripts/qa/kmsclient/main.go](../../scripts/qa/kmsclient/main.go)
- **Overall Verdict:** **PASS**

## Environment & Component Versions

| Component | Version / Image |
| --- | --- |
| Go | \`${GO_VER}\` |
| gosec | \`github.com/securego/gosec/v2/cmd/gosec@v2.30.0\` |
| Grype | \`${GRYPE_VER}\` |
| Podman | \`${PODMAN_VER}\` |
| Kubernetes API Server | \`registry.k8s.io/kube-apiserver:v1.37.0\` |
| etcd | \`registry.k8s.io/etcd:3.7.0-0\` |
| kubectl | Client \`${KUBECTL_VER}\` |
| HashiCorp Vault | \`docker.io/hashicorp/vault:latest\` (\`${VAULT_CERT_VER}\`) |
| Pure-Go OCI Base | \`gcr.io/distroless/static-debian13:nonroot\` (\`65532:65532\`, \`${PURE_IMG_SIZE}\` bytes) |
| SoftHSM OCI Base | \`docker.io/library/debian:bookworm-slim\` (\`65532:65532\`, hsm=\`${HSM_IMG_SIZE}\`B, init=\`${INIT_IMG_SIZE}\`B) |
| swtpm | \`$(swtpm --version | head -n 1)\` |

## Executive QA Summary

| Phase | Scope | Result | Key Evidence |
| --- | --- | --- | --- |
| Phase 1 | Static checks, \`gosec\`, \`NOTICE\` check, \`-race\` unit tests, pure-Go/CGO builds & Grype scans | **PASS** | \`make vet\` & \`./scripts/generate-notice.sh --check\` exit 0; \`${GOSEC_SUMMARY}\`; \`CGO_ENABLED=0\` & \`-race\` PASS; Grype repo, binaries & all 4 OCI archives (\`--only-fixed --fail-on high\`) report \`No vulnerabilities found\` |
| Phase 2 | SoftHSM / PKCS#11 KMSv2 gRPC E2E, socket perms, \`/metrics\` & multi-key rotation | **PASS** | Socket mode \`${HSM_SOCK_MODE}\`, 3 round-trips (up to 65,534B), 4 negative tests, 16-worker concurrency, Prometheus \`/metrics\` & \`/healthz=ok\`, rotated \`kleidi-v2\` + historical \`kleidi-kms-plugin\` decrypt, clean shutdown \`ExitCode=${HSM_EXIT}/${HSM_ROT_EXIT}\` |
| Phase 3 | Vault mTLS \`cert\` auth, rotation sync, bg \`LifetimeWatcher\` renewal & degraded \`Status()\` | **PASS** | Socket mode \`${VAULT_SOCK_MODE}\`, immediate \`v1\`->\`v2\` \`Encrypt\` sync, background \`Token renew successful.\`, paused Vault triggered non-fatal degraded \`Status()\` (\`Running=${VAULT_PLUGIN_ALIVE}\`) & recovered to \`ok\`, clean shutdown \`ExitCode=${VAULT_EXIT}\` |
| Phase 4 | Kubernetes \`v1.37.0\` + \`etcd\` \`3.7.0-0\` + Vault K8s auth (\`TokenReview\`) & rotation | **PASS** | API server \`/readyz=${K8S_READYZ}\`; \`etcd\` encrypted \`k8s:enc:kms:v2:kleidi-kms-plugin:\` (\`vault:v1:\` & \`vault:v2:\`) with zero plaintext; \`kubectl\` decrypted both Secrets; clean shutdown \`ExitCode=${K8S_VAULT_EXIT}\` |
| Phase 5 | Kubernetes \`v1.37.0\` + \`etcd\` \`3.7.0-0\` + SoftHSM & CLI flag validation | **PASS** | \`etcd\` encrypted with zero plaintext; \`kubectl\` decrypted both Secrets; malformed CLI flags/modes rejected cleanly without panic; clean shutdown \`ExitCode=${K8S_HSM_EXIT}\` |
| Phase 6 | TPM 2.0 (\`swtpm\`) KMSv2 E2E, HA \`Duplicate\`/\`Import\`, DR escrow & Kubernetes encryption | **PASS** | Socket mode \`${TPM2_SOCK_MODE}\`, \`/metrics\` & \`/healthz=${TPM2_HEALTHZ_OUT}\`, HA \`node1\`->\`node2\` duplicate+import, DR escrow recover, rotated key \`${TPM2_KEY_V2}\` verified in \`etcd\` & \`kubectl\`, clean shutdown \`ExitCode=${K8S_TPM2_EXIT}\` |
| Phase 7 | Hardened distroless TPM2 container, \`sd_notify\`, \`init-softhsm.sh\` & \`.deb\`/\`.rpm\`/\`.tar.gz\` packages | **PASS** | Non-root distroless (\`${PURE_IMG_SIZE}\`B) + \`swtpm\` KMSv2 PASS (\`ExitCode=${PURE_TPM_EXIT}\`); \`sd_notify\` \`${SD_NOTIFY_EVENTS}\`; idempotent \`init-softhsm.sh\`; \`SHA256SUMS\` + \`dpkg-deb\` verified (\`amd64\`/\`arm64\`) |
| Phase 8 | Standalone Linux (\`kleidi.crypto.v1\`), CLI \`encrypt\`/\`decrypt\`/\`status\`, \`-mode=both\`, Vault AppRole & live mTLS cert reload | **PASS** | Standalone + direct TPM2 & \`-mode=both\` round-trips PASS (\`ExitCode=${P8_TPM_EXIT}/${P8_BOTH_EXIT}\`); Vault AppRole PASS (\`ExitCode=${P8_APPROLE_EXIT}\`); live \`client1\`->\`client2\` TLS reload logged & verified (\`ExitCode=${P8_CERT_EXIT}\`) |

---

## Detailed Phase Results

### Phase 1 — Static Checks, \`gosec\`, \`NOTICE\`, Unit/Race Tests & Grype

- **\`make vet\`**: exited \`0\`
- **\`make gosec\`**: \`${GOSEC_SUMMARY}\`
- **\`./scripts/generate-notice.sh --check\`**: exited \`0\` ([NOTICE](../../NOTICE))
- **\`go test -count=1 -race -v -cover ./...\`**:
${RACE_SUMMARY}
- **Container & Binary Builds:** \`CGO_ENABLED=0\` pure-Go + \`CGO_ENABLED=1\` binaries + \`localhost/kleidi-kms-plugin:pure-qa\` (\`${PURE_IMG_SIZE}\`B, \`65532:65532\`), \`vault-qa\`, \`hsm-qa\` (\`${HSM_IMG_SIZE}\`B, \`65532:65532\`), and \`localhost/kleidi-kms-init:hsm-qa\` (\`${INIT_IMG_SIZE}\`B, \`65532:65532\`).
- **Grype Scans:**
  - Repository (\`grype dir:.\`): \`${GRYPE_REPO}\`
  - CGO binary (\`grype file:...\`): \`${GRYPE_BIN}\`
  - Pure-Go binary (\`grype file:...\`): \`${GRYPE_PURE_BIN}\`
  - Extracted container binary: \`${GRYPE_CTR}\`
  - OCI images (\`grype docker-archive: --only-fixed --fail-on high\`): pure=\`${GRYPE_IMG_PURE}\`, vault=\`${GRYPE_IMG_VAULT}\`, hsm=\`${GRYPE_IMG_HSM}\`, init=\`${GRYPE_IMG_INIT}\`

### Phase 2 — SoftHSM / PKCS#11 E2E, \`/metrics\`, Socket Mode & Multi-Key Rotation

\`\`\`text
socket_mode=${HSM_SOCK_MODE}
${HSM_FULL_OUT}
metrics_healthz=${HSM_HEALTHZ_OUT}
uid_log=${HSM_LOG_UID}
exit_code=${HSM_EXIT}
\`\`\`

Multi-key label rotation (\`activeKeyLabel=kleidi-v2\`, \`keyLabels=["kleidi-kms-plugin","kleidi-v2"]\`, \`socket_mode=${HSM_ROT_SOCK_MODE}\`):

\`\`\`text
${HSM_ROT_STATUS}
${HSM_ROT_ENC}
${HSM_ROT_DEC_V1}
${HSM_ROT_DEC_V2}
exit_code=${HSM_ROT_EXIT}
\`\`\`

### Phase 3 — Vault mTLS \`cert\` Auth, Rotation Sync, Background Renewal & Degraded \`Status()\`

\`\`\`text
socket_mode=${VAULT_SOCK_MODE}
${VAULT_FULL_OUT}
${VAULT_ENC_V1}
${VAULT_ENC_V2}
${VAULT_DEC_V1}
${VAULT_DEC_V2}
bg_renewal=${RENEW_LOG}
degraded_check=${VAULT_DEGRADED_OUT} plugin_running=${VAULT_PLUGIN_ALIVE}
recovered_check=${VAULT_RECOVERED_OUT}
uid_log=${VAULT_LOG_UID}
exit_code=${VAULT_EXIT}
\`\`\`

### Phase 4 — Kubernetes \`v1.37.0\` + \`etcd\` \`3.7.0-0\` + Vault Kubernetes Auth & Rotation

- API server \`/readyz\`: \`${K8S_READYZ}\`
- Post-encryption \`etcd\` confirmed \`k8s:enc:kms:v2:kleidi-kms-plugin:\` (\`vault:v1:\`) for \`prekleidi\` & \`postkleidi\` and \`vault:v2:\` for rotated \`prekleidi\`, with zero plaintext \`mydata\`.
- \`kubectl\` decrypted values: \`prekleidi=${K8S_VAULT_PRE_DEC}\`, \`postkleidi=${K8S_VAULT_POST_DEC}\`
- Graceful shutdown: \`ExitCode=${K8S_VAULT_EXIT}\`

### Phase 5 — Kubernetes \`v1.37.0\` + \`etcd\` \`3.7.0-0\` + SoftHSM & CLI Validation

- Post-encryption \`etcd\` confirmed \`k8s:enc:kms:v2:kleidi-kms-plugin:\` for \`pre-softhsm\` & \`post-softhsm\` with zero plaintext \`mydata\`.
- \`kubectl\` decrypted values: \`pre-softhsm=${K8S_HSM_PRE_DEC}\`, \`post-softhsm=${K8S_HSM_POST_DEC}\`
- Graceful shutdown: \`ExitCode=${K8S_HSM_EXIT}\`

### Phase 6 — TPM 2.0 (\`swtpm\`) KMSv2 E2E, HA \`Duplicate\`/\`Import\`, DR Escrow & Kubernetes Encryption

\`\`\`text
${TPM2_INIT_OUT}
${TPM2_IMPORT_OUT}
${TPM2_ESCROW_OUT}
${TPM2_ROT_OUT}
socket_mode=${TPM2_SOCK_MODE}
${TPM2_FULL_OUT}
metrics_healthz=${TPM2_HEALTHZ_OUT}
exit_code=${K8S_TPM2_EXIT}
\`\`\`

- Post-encryption \`etcd\` confirmed \`k8s:enc:kms:v2:kleidi-kms-plugin:\` and active rotated key \`${TPM2_KEY_V2}\` for \`post-tpm2\` with zero plaintext \`mydata\`.
- \`kubectl\` decrypted value: \`post-tpm2=${K8S_TPM2_POST_DEC}\`

### Phase 7 — Hardened Pure-Go Container, \`sd_notify\`, \`init-softhsm.sh\` & Packaging

\`\`\`text
pure_tpm2_container=${PURE_TPM_FULL}
pure_tpm2_healthz=${PURE_TPM_HEALTHZ}
pure_tpm2_exit=${PURE_TPM_EXIT}
pure_nocgo_softhsm_guard=$(echo "$CLI_PURE_NOCGO" | tail -n 1)
sd_notify_events=${SD_NOTIFY_EVENTS}
init_softhsm_idempotent=${INIT_SECOND_OUT}
packages=${PKG_LS_SUMMARY}
\`\`\`

### Phase 8 — Standalone Linux (\`kleidi.crypto.v1\`), CLI, Dual Mode, Vault AppRole & Dynamic Cert Reload

\`\`\`text
standalone_tpm2_status=${P8_TPM_STATUS}
standalone_tpm2_exit=${P8_TPM_EXIT}
dual_mode_kms_status=${P8_BOTH_KMS}
dual_mode_exit=${P8_BOTH_EXIT}
vault_approle_status=${P8_APPROLE_STATUS}
vault_approle_exit=${P8_APPROLE_EXIT}
vault_cert_reload_status=${P8_CERT_STATUS}
vault_cert_reload_log=Reloaded Vault TLS client certificate
vault_cert_reload_exit=${P8_CERT_EXIT}
\`\`\`

### CLI Negative Checks (no panics)
- CLI negative checks (no panics):
  - \`${CLI_BAD_URL}\`
  - \`${CLI_HTTP}\`
  - \`${CLI_BAD_MODE}\`
  - \`${CLI_BAD_PROV}\`
  - \`${CLI_TPM}\`

## Cleanup Verification

- \`podman ps -a --filter name=qa\`: empty
- Temporary \`-qa\` images and \`/tmp/kleidi-qa.*\` scratch directory removed.
EOF

echo "==> [QA] Generated $REPORT_FILE"
