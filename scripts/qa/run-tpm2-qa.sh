#!/usr/bin/env bash
# Standalone TPM 2.0 (swtpm) E2E: init, HA duplicate/import, DR escrow, rotation,
# KMSv2 server, plus negative checks for the Phase 2 review fixes.
# Needs: go, swtpm, curl. No containers / Kubernetes / network required.
set -euo pipefail
cd "$(dirname "$0")/../.."

WORKDIR="$(mktemp -d /tmp/kleidi-tpm2-qa.XXXXXX)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT
trap 'echo "TPM2 QA FAILED at line $LINENO" >&2' ERR

pass() { echo "  PASS: $*"; }
expect_fail() { # description, command...
  local d="$1"; shift
  if "$@" >"$WORKDIR/neg.out" 2>&1; then echo "  FAIL (expected failure): $d" >&2; cat "$WORKDIR/neg.out" >&2; exit 1; fi
  pass "$d"
}
wait_sock() { for _ in $(seq 1 60); do [[ -S "$1" ]] && return 0; sleep 0.25; done; echo "timeout: $1" >&2; return 1; }

BIN="$WORKDIR/kleidi"; KC="$WORKDIR/kmsclient"
CGO_ENABLED=1 go build -o "$BIN" ./cmd/kleidi
go build -o "$KC" ./scripts/qa/kmsclient

start_node() {
  local n="$1" b="$WORKDIR/$1"
  mkdir -p "$b/state" "$b/keys"
  swtpm socket --tpm2 --tpmstate "dir=$b/state" \
    --server "type=unixio,path=$b/swtpm.sock" --ctrl "type=unixio,path=$b/swtpm-ctrl.sock" \
    --flags not-need-init,startup-clear >"$b/swtpm.log" 2>&1 &
  PIDS+=("$!")
  wait_sock "$b/swtpm.sock"
  cat >"$WORKDIR/$n.json" <<EOF
{"device":"unix://$b/swtpm.sock","keyDir":"$b/keys","srkHandle":"0x81000001","autoInit":true}
EOF
}
for n in node1 node2 dr; do start_node "$n"; done
B="$WORKDIR/bundles"; mkdir -p "$B"
PASS="qa-dr-escrow-passphrase"

echo "==> init / HA / DR"
OUT="$("$BIN" tpm init -configfile="$WORKDIR/node1.json")"; echo "$OUT"
V1="$(echo "$OUT" | sed -n 's/.*activeKeyID=\([^ ]*\).*/\1/p')"; [[ -n "$V1" ]]
"$BIN" tpm export-srk -configfile="$WORKDIR/node2.json" -out="$B/srk.json"
"$BIN" tpm wrap-for-node -configfile="$WORKDIR/node1.json" -target-srk="$B/srk.json" -out="$B/dup.json"
"$BIN" tpm import-bundle -configfile="$WORKDIR/node2.json" -in="$B/dup.json"
pass "HA duplicate/import"
expect_fail "re-import of an existing keyID is refused (no overwrite)" \
  "$BIN" tpm import-bundle -configfile="$WORKDIR/node2.json" -in="$B/dup.json"
[[ "$(stat -c %a "$B/dup.json")" == "600" ]]; pass "bundle written with mode 0600"

KLEIDI_ESCROW_PASSPHRASE="$PASS" "$BIN" tpm escrow-export -configfile="$WORKDIR/node1.json" -out="$B/escrow.json"
KLEIDI_ESCROW_PASSPHRASE="$PASS" "$BIN" tpm escrow-recover -configfile="$WORKDIR/dr.json" -in="$B/escrow.json"
pass "DR escrow export/recover"
expect_fail "short escrow passphrase rejected" \
  env KLEIDI_ESCROW_PASSPHRASE="short-pass-123" "$BIN" tpm escrow-export -configfile="$WORKDIR/node1.json" -out="$B/x.json"
sed 's/"iterations": [0-9]*/"iterations": 999999999/' "$B/escrow.json" >"$B/escrow-bad.json"
expect_fail "escrow bundle with absurd iteration count rejected" \
  env KLEIDI_ESCROW_PASSPHRASE="$PASS" "$BIN" tpm escrow-recover -configfile="$WORKDIR/dr.json" -in="$B/escrow-bad.json"

echo "==> rotation + KMSv2 server"
OUT="$("$BIN" tpm rotate -configfile="$WORKDIR/node1.json")"; echo "$OUT"
V2="$(echo "$OUT" | sed -n 's/.*activeKeyID=\([^ ]*\).*/\1/p')"; [[ -n "$V2" && "$V2" != "$V1" ]]
SOCK="$WORKDIR/kms.sock"
"$BIN" -provider=tpm2 -configfile="$WORKDIR/node1.json" -listen="unix://$SOCK" -socket-mode=0600 \
  -metrics-addr=127.0.0.1:19193 >"$WORKDIR/server.log" 2>&1 &
SPID=$!; PIDS+=("$SPID")
wait_sock "$SOCK"
[[ "$(stat -c %a "$SOCK")" == "600" ]]; pass "socket mode 0600"
"$KC" -socket="$SOCK" -mode=full; pass "KMSv2 full cycle (status/encrypt/decrypt)"
for _ in $(seq 1 40); do curl -sf http://127.0.0.1:19193/healthz >/dev/null && break; sleep 0.25; done
[[ "$(curl -sf http://127.0.0.1:19193/healthz | tr -d '\n')" == "ok" ]]; pass "/healthz ok"
curl -sf http://127.0.0.1:19193/metrics | grep -q 'kleidi_kms_provider_healthy{provider="tpm2"} 1'; pass "/metrics provider healthy"

echo "==> V2 HA import + persistence across restart"
"$BIN" tpm wrap-for-node -configfile="$WORKDIR/node1.json" -target-srk="$B/srk.json" -key-id="$V2" -out="$B/dup2.json"
"$BIN" tpm import-bundle -configfile="$WORKDIR/node2.json" -in="$B/dup2.json"
ACTIVE="$(sed -n 's/.*"activeKeyID": "\([^"]*\)".*/\1/p' "$WORKDIR/node2/keys/active.json")"
[[ "$ACTIVE" == "$V2" ]]; pass "newer imported version promoted to active"
kill -TERM "$SPID"; set +e; wait "$SPID"; RC=$?; set -e
[[ "$RC" == "0" ]]; pass "clean shutdown (exit 0)"
ls "$WORKDIR"/node1/keys/*.json >/dev/null; ! ls "$WORKDIR"/node1/keys/.tmp-* >/dev/null 2>&1; pass "no leftover temp files"
echo "TPM2 QA PASSED"
