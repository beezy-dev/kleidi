# End-to-End QA Report — `0dc61ba`

- **Commit:** `0dc61ba1f761f6b32ff3607de01ac7331b600efd` (`0dc61ba`)
- **Branch:** `v2/phase-3-systemd-containers`
- **Date:** 2026-12-17
- **Harness:** [scripts/qa/run-e2e-qa.sh](../../scripts/qa/run-e2e-qa.sh) & [scripts/qa/kmsclient/main.go](../../scripts/qa/kmsclient/main.go)
- **Overall Verdict:** **PASS**

## Environment & Component Versions

| Component | Version / Image |
| --- | --- |
| Go | `go version go1.27.5 linux/amd64` |
| gosec | `github.com/securego/gosec/v2/cmd/gosec@v2.30.0` |
| Grype | `0.122.1` |
| Podman | `podman version 5.7.0` |
| Kubernetes API Server | `registry.k8s.io/kube-apiserver:v1.37.0` |
| etcd | `registry.k8s.io/etcd:3.7.0-0` |
| kubectl | Client `v1.36.5` |
| HashiCorp Vault | `docker.io/hashicorp/vault:latest` (`Vault v2.2.2 (c56e7e670bd8c79104c27b6c10138226538a6db2), built 2026-11-11T13:53:02Z`) |
| Pure-Go OCI Base | `gcr.io/distroless/static-debian13:nonroot` (`65532:65532`, `21107608` bytes) |
| SoftHSM OCI Base | `docker.io/library/debian:bookworm-slim` (`65532:65532`, hsm=`145243865`B, init=`126985869`B) |
| swtpm | `TPM emulator version 0.10.1, Copyright (c) 2014-2022 IBM Corp. and others` |

## Executive QA Summary

| Phase | Scope | Result | Key Evidence |
| --- | --- | --- | --- |
| Phase 1 | Static checks, `gosec`, `NOTICE` check, `-race` unit tests, pure-Go/CGO builds & Grype scans | **PASS** | `make vet` & `./scripts/generate-notice.sh --check` exit 0; `Issues : 0`; `CGO_ENABLED=0` & `-race` PASS; Grype repo, binaries & all 4 OCI archives (`--only-fixed --fail-on high`) report `No vulnerabilities found` |
| Phase 2 | SoftHSM / PKCS#11 KMSv2 gRPC E2E, socket perms, `/metrics` & multi-key rotation | **PASS** | Socket mode `600`, 3 round-trips (up to 65,534B), 4 negative tests, 16-worker concurrency, Prometheus `/metrics` & `/healthz=ok`, rotated `kleidi-v2` + historical `kleidi-kms-plugin` decrypt, clean shutdown `ExitCode=0/0` |
| Phase 3 | Vault mTLS `cert` auth, rotation sync, bg `LifetimeWatcher` renewal & degraded `Status()` | **PASS** | Socket mode `600`, immediate `v1`->`v2` `Encrypt` sync, background `Token renew successful.`, paused Vault triggered non-fatal degraded `Status()` (`Running=true`) & recovered to `ok`, clean shutdown `ExitCode=0` |
| Phase 4 | Kubernetes `v1.37.0` + `etcd` `3.7.0-0` + Vault K8s auth (`TokenReview`) & rotation | **PASS** | API server `/readyz=ok`; `etcd` encrypted `k8s:enc:kms:v2:kleidi-kms-plugin:` (`vault:v1:` & `vault:v2:`) with zero plaintext; `kubectl` decrypted both Secrets; clean shutdown `ExitCode=0` |
| Phase 5 | Kubernetes `v1.37.0` + `etcd` `3.7.0-0` + SoftHSM & CLI flag validation | **PASS** | `etcd` encrypted with zero plaintext; `kubectl` decrypted both Secrets; malformed CLI flags/modes rejected cleanly without panic; clean shutdown `ExitCode=0` |
| Phase 6 | TPM 2.0 (`swtpm`) KMSv2 E2E, HA `Duplicate`/`Import`, DR escrow & Kubernetes encryption | **PASS** | Socket mode `600`, `/metrics` & `/healthz=ok`, HA `node1`->`node2` duplicate+import, DR escrow recover, rotated key `kleidi-kms-plugin_v2_1797515494` verified in `etcd` & `kubectl`, clean shutdown `ExitCode=0` |
| Phase 7 | Hardened distroless TPM2 container, `sd_notify`, `init-softhsm.sh` & `.deb`/`.rpm`/`.tar.gz` packages | **PASS** | Non-root distroless (`21107608`B) + `swtpm` KMSv2 PASS (`ExitCode=0`); `sd_notify` `READY=1 STOPPING=1`; idempotent `init-softhsm.sh`; `SHA256SUMS` + `dpkg-deb` verified (`amd64`/`arm64`) |

---

## Detailed Phase Results

### Phase 1 — Static Checks, `gosec`, `NOTICE`, Unit/Race Tests & Grype

- **`make vet`**: exited `0`
- **`make gosec`**: `Issues : 0`
- **`./scripts/generate-notice.sh --check`**: exited `0` ([NOTICE](../../NOTICE))
- **`go test -count=1 -race -v -cover ./...`**:
  - ?   	github.com/beezy-dev/kleidi/internal/core	[no test files]
  - ok  	github.com/beezy-dev/kleidi/internal/logger	1.021s	coverage: 100.0% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/observability	1.051s	coverage: 90.8% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/providers	14.073s	coverage: 65.5% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/providers/tpm2	6.616s	coverage: 73.7% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/server/kmsv2	1.105s	coverage: 84.7% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/systemd	1.021s	coverage: 89.5% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/utils	1.042s	coverage: 32.7% of statements
- **Container & Binary Builds:** `CGO_ENABLED=0` pure-Go + `CGO_ENABLED=1` binaries + `localhost/kleidi-kms-plugin:pure-qa` (`21107608`B, `65532:65532`), `vault-qa`, `hsm-qa` (`145243865`B, `65532:65532`), and `localhost/kleidi-kms-init:hsm-qa` (`126985869`B, `65532:65532`).
- **Grype Scans:**
  - Repository (`grype dir:.`): `No vulnerabilities found`
  - CGO binary (`grype file:...`): `No vulnerabilities found`
  - Pure-Go binary (`grype file:...`): `No vulnerabilities found`
  - Extracted container binary: `No vulnerabilities found`
  - OCI images (`grype docker-archive: --only-fixed --fail-on high`): pure=`No vulnerabilities found`, vault=`No vulnerabilities found`, hsm=`No vulnerabilities found`, init=`No vulnerabilities found`

### Phase 2 — SoftHSM / PKCS#11 E2E, `/metrics`, Socket Mode & Multi-Key Rotation

```text
socket_mode=600
STATUS_INITIAL version=v2 healthz=ok key_id=kleidi-kms-plugin
ROUNDTRIP_OK case=small-string key_id=kleidi-kms-plugin pt_bytes=16 ct_bytes=48
ROUNDTRIP_OK case=binary-bytes key_id=kleidi-kms-plugin pt_bytes=256 ct_bytes=288
ROUNDTRIP_OK case=large-64k key_id=kleidi-kms-plugin pt_bytes=65534 ct_bytes=65566
NEG_TEST_OK missing_annotations
NEG_TEST_OK wrong_annotation_version
NEG_TEST_OK tampered_ciphertext
NEG_TEST_OK mismatched_keyid
STATUS_FINAL version=v2 healthz=ok key_id=kleidi-kms-plugin
CONCURRENT_OK workers=16 iters=5
metrics_healthz=ok
uid_log=2026-12-17T13:47:13.795Z	debug	providers/pkcs11.go:186	Received encrypt request	{"uid": "qa-enc-small-string"}
exit_code=0
```

Multi-key label rotation (`activeKeyLabel=kleidi-v2`, `keyLabels=["kleidi-kms-plugin","kleidi-v2"]`, `socket_mode=660`):

```text
STATUS version=v2 healthz=ok key_id=kleidi-v2
ENCRYPTED key_id=kleidi-v2 bytes=45 -> /tmp/kleidi-qa.eSKict/hsm/v2.json
DECRYPTED_OK key_id=kleidi-kms-plugin plaintext="hsm-v1-secret"
DECRYPTED_OK key_id=kleidi-v2 plaintext="hsm-v2-secret"
exit_code=0
```

### Phase 3 — Vault mTLS `cert` Auth, Rotation Sync, Background Renewal & Degraded `Status()`

```text
socket_mode=600
STATUS_INITIAL version=v2 healthz=ok key_id=kleidi-kms-plugin_1_1797515237
ROUNDTRIP_OK case=small-string key_id=kleidi-kms-plugin_1_1797515237 pt_bytes=16 ct_bytes=69
ROUNDTRIP_OK case=binary-bytes key_id=kleidi-kms-plugin_1_1797515237 pt_bytes=256 ct_bytes=389
ROUNDTRIP_OK case=large-64k key_id=kleidi-kms-plugin_1_1797515237 pt_bytes=65534 ct_bytes=87425
NEG_TEST_OK missing_annotations
NEG_TEST_OK wrong_annotation_version
NEG_TEST_OK tampered_ciphertext
NEG_TEST_OK mismatched_keyid
STATUS_FINAL version=v2 healthz=ok key_id=kleidi-kms-plugin_1_1797515237
CONCURRENT_OK workers=16 iters=5
ENCRYPTED key_id=kleidi-kms-plugin_1_1797515237 bytes=69 -> /tmp/kleidi-qa.eSKict/vault-cert/v1.json
ENCRYPTED key_id=kleidi-kms-plugin_2_1797515238 bytes=69 -> /tmp/kleidi-qa.eSKict/vault-cert/v2.json
DECRYPTED_OK key_id=kleidi-kms-plugin_1_1797515237 plaintext="vault-v1-secret"
DECRYPTED_OK key_id=kleidi-kms-plugin_2_1797515238 plaintext="vault-v2-secret"
bg_renewal=2026-12-17T13:47:17.769Z	info	providers/hvault.go:622	Token renew successful.
degraded_check=STATUS_DEGRADED err=<nil> healthz=nok plugin_running=true
recovered_check=STATUS version=v2 healthz=ok key_id=kleidi-kms-plugin_2_1797515238
uid_log=2026-12-17T13:47:18.272Z	debug	providers/hvault.go:214	Received encrypt request	{"uid": "qa-enc-small-string"}
exit_code=0
```

### Phase 4 — Kubernetes `v1.37.0` + `etcd` `3.7.0-0` + Vault Kubernetes Auth & Rotation

- API server `/readyz`: `ok`
- Post-encryption `etcd` confirmed `k8s:enc:kms:v2:kleidi-kms-plugin:` (`vault:v1:`) for `prekleidi` & `postkleidi` and `vault:v2:` for rotated `prekleidi`, with zero plaintext `mydata`.
- `kubectl` decrypted values: `prekleidi=mydata`, `postkleidi=mydata`
- Graceful shutdown: `ExitCode=0`

### Phase 5 — Kubernetes `v1.37.0` + `etcd` `3.7.0-0` + SoftHSM & CLI Validation

- Post-encryption `etcd` confirmed `k8s:enc:kms:v2:kleidi-kms-plugin:` for `pre-softhsm` & `post-softhsm` with zero plaintext `mydata`.
- `kubectl` decrypted values: `pre-softhsm=mydata`, `post-softhsm=mydata`
- Graceful shutdown: `ExitCode=0`

### Phase 6 — TPM 2.0 (`swtpm`) KMSv2 E2E, HA `Duplicate`/`Import`, DR Escrow & Kubernetes Encryption

```text
TPM2 initialized activeKeyID=kleidi-kms-plugin_v1_1797515494 healthz=ok
Imported keyID=kleidi-kms-plugin_v1_1797515494 version=1 into /tmp/kleidi-qa.eSKict/tpm2/node2/keys
Recovered keyID=kleidi-kms-plugin_v1_1797515494 version=1 into /tmp/kleidi-qa.eSKict/tpm2/dr/keys
TPM2 rotated activeKeyID=kleidi-kms-plugin_v2_1797515494
socket_mode=600
STATUS_INITIAL version=v2 healthz=ok key_id=kleidi-kms-plugin_v2_1797515494
ROUNDTRIP_OK case=small-string key_id=kleidi-kms-plugin_v2_1797515494 pt_bytes=16 ct_bytes=44
ROUNDTRIP_OK case=binary-bytes key_id=kleidi-kms-plugin_v2_1797515494 pt_bytes=256 ct_bytes=284
ROUNDTRIP_OK case=large-64k key_id=kleidi-kms-plugin_v2_1797515494 pt_bytes=65534 ct_bytes=65562
NEG_TEST_OK missing_annotations
NEG_TEST_OK wrong_annotation_version
NEG_TEST_OK tampered_ciphertext
NEG_TEST_OK mismatched_keyid
STATUS_FINAL version=v2 healthz=ok key_id=kleidi-kms-plugin_v2_1797515494
CONCURRENT_OK workers=16 iters=5
metrics_healthz=ok
exit_code=0
```

- Post-encryption `etcd` confirmed `k8s:enc:kms:v2:kleidi-kms-plugin:` and active rotated key `kleidi-kms-plugin_v2_1797515494` for `post-tpm2` with zero plaintext `mydata`.
- `kubectl` decrypted value: `post-tpm2=mydata`

### Phase 7 — Hardened Pure-Go Container, `sd_notify`, `init-softhsm.sh` & Packaging

```text
pure_tpm2_container=STATUS_INITIAL version=v2 healthz=ok key_id=kleidi-kms-plugin_v1_1797515553
ROUNDTRIP_OK case=small-string key_id=kleidi-kms-plugin_v1_1797515553 pt_bytes=16 ct_bytes=44
ROUNDTRIP_OK case=binary-bytes key_id=kleidi-kms-plugin_v1_1797515553 pt_bytes=256 ct_bytes=284
ROUNDTRIP_OK case=large-64k key_id=kleidi-kms-plugin_v1_1797515553 pt_bytes=65534 ct_bytes=65562
NEG_TEST_OK missing_annotations
NEG_TEST_OK wrong_annotation_version
NEG_TEST_OK tampered_ciphertext
NEG_TEST_OK mismatched_keyid
STATUS_FINAL version=v2 healthz=ok key_id=kleidi-kms-plugin_v1_1797515553
CONCURRENT_OK workers=16 iters=5
pure_tpm2_healthz=ok
pure_tpm2_exit=0
pure_nocgo_softhsm_guard=	runtime/proc.go:302
sd_notify_events=READY=1 STOPPING=1
init_softhsm_idempotent=SoftHSM tokens already initialized in /var/lib/softhsm/tokens; skipping.
packages=kleidi_2.0.0-rc.0dc61ba_linux_amd64.deb (6.7M),kleidi_2.0.0-rc.0dc61ba_linux_amd64.rpm (6.7M) kleidi_2.0.0-rc.0dc61ba_linux_amd64.tar.gz (6.4M),kleidi_2.0.0-rc.0dc61ba_linux_arm64.deb (6.0M) kleidi_2.0.0-rc.0dc61ba_linux_arm64.rpm (6.1M),kleidi_2.0.0-rc.0dc61ba_linux_arm64.tar.gz (5.8M)
```

### CLI Negative Checks (no panics)
- CLI negative checks (no panics):
  - `rc=1 args=(-listen=://bad-url) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-listen=http://127.0.0.1:8080) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-socket-mode=0777) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-provider=invalid) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-provider=tpm -configfile=/nonexistent/tpm.json) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`

## Cleanup Verification

- `podman ps -a --filter name=qa`: empty
- Temporary `-qa` images and `/tmp/kleidi-qa.*` scratch directory removed.
