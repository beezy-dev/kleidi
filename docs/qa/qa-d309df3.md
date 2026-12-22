# End-to-End QA Report — `d309df3`

- **Commit:** `d309df362fe78aa0945e8ce40989a4e462ef958b` (`d309df3`)
- **Branch:** `v2/phase-1-core-provider`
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
| SoftHSM / Base OS | `quay.io/centos/centos:stream9` |

## Executive QA Summary

| Phase | Scope | Result | Key Evidence |
| --- | --- | --- | --- |
| Phase 1 | Static checks, `gosec`, `NOTICE` check, `-race` unit tests, builds & Grype scans | **PASS** | `make vet` & `./scripts/generate-notice.sh --check` exit 0; `Issues : [1;32m0[0m`; all packages PASS under `-race`; Grype repo, binary & container binary report `No vulnerabilities found` |
| Phase 2 | SoftHSM / PKCS#11 KMSv2 gRPC E2E, socket perms, `/metrics` & multi-key rotation | **PASS** | Socket mode `600`, 3 round-trips (up to 65,534B), 4 negative tests, 16-worker concurrency, Prometheus `/metrics` & `/healthz=ok`, rotated `kleidi-v2` + historical `kleidi-kms-plugin` decrypt, clean shutdown `ExitCode=0/0` |
| Phase 3 | Vault mTLS `cert` auth, rotation sync, bg `LifetimeWatcher` renewal & degraded `Status()` | **PASS** | Socket mode `600`, immediate `v1`->`v2` `Encrypt` sync, background `Token renew successful.`, paused Vault triggered non-fatal degraded `Status()` (`Running=true`) & recovered to `ok`, clean shutdown `ExitCode=0` |
| Phase 4 | Kubernetes `v1.37.0` + `etcd` `3.7.0-0` + Vault K8s auth (`TokenReview`) & rotation | **PASS** | API server `/readyz=ok`; `etcd` encrypted `k8s:enc:kms:v2:kleidi-kms-plugin:` (`vault:v1:` & `vault:v2:`) with zero plaintext; `kubectl` decrypted both Secrets; clean shutdown `ExitCode=0` |
| Phase 5 | Kubernetes `v1.37.0` + `etcd` `3.7.0-0` + SoftHSM & CLI flag validation | **PASS** | `etcd` encrypted with zero plaintext; `kubectl` decrypted both Secrets; malformed CLI flags/modes rejected cleanly without panic; clean shutdown `ExitCode=0` |

---

## Detailed Phase Results

### Phase 1 — Static Checks, `gosec`, `NOTICE`, Unit/Race Tests & Grype

- **`make vet`**: exited `0`
- **`make gosec`**: `Issues : [1;32m0[0m`
- **`./scripts/generate-notice.sh --check`**: exited `0` ([NOTICE](../../NOTICE))
- **`go test -count=1 -race -v -cover ./...`**:
  - ?   	github.com/beezy-dev/kleidi/internal/core	[no test files]
  - ok  	github.com/beezy-dev/kleidi/internal/logger	1.021s	coverage: 100.0% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/observability	1.042s	coverage: 89.6% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/providers	11.710s	coverage: 63.0% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/server/kmsv2	1.086s	coverage: 85.1% of statements
  - ok  	github.com/beezy-dev/kleidi/internal/utils	1.034s	coverage: 78.9% of statements
- **Container & Binary Builds:** `CGO_ENABLED=1` binary + `localhost/kleidi-kms-plugin:vault-qa`, `localhost/kleidi-kms-plugin:hsm-qa`, `localhost/kleidi-kms-init:hsm-qa` exited `0` (including `go test -v ./...` inside image builds).
- **Grype Scans:**
  - Repository (`grype dir:.`): `No vulnerabilities found`
  - Compiled binary (`grype file:...`): `No vulnerabilities found`
  - Extracted container binary: `No vulnerabilities found`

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
uid_log=2026-12-17T08:34:14.867Z	debug	providers/pkcs11.go:161	Received encrypt request	{"uid": "qa-enc-small-string"}
exit_code=0
```

Multi-key label rotation (`activeKeyLabel=kleidi-v2`, `keyLabels=["kleidi-kms-plugin","kleidi-v2"]`, `socket_mode=660`):

```text
STATUS version=v2 healthz=ok key_id=kleidi-v2
ENCRYPTED key_id=kleidi-v2 bytes=45 -> /tmp/kleidi-qa.FvnT7t/hsm/v2.json
DECRYPTED_OK key_id=kleidi-kms-plugin plaintext="hsm-v1-secret"
DECRYPTED_OK key_id=kleidi-v2 plaintext="hsm-v2-secret"
exit_code=0
```

### Phase 3 — Vault mTLS `cert` Auth, Rotation Sync, Background Renewal & Degraded `Status()`

```text
socket_mode=600
STATUS_INITIAL version=v2 healthz=ok key_id=kleidi-kms-plugin_1_1797496457
ROUNDTRIP_OK case=small-string key_id=kleidi-kms-plugin_1_1797496457 pt_bytes=16 ct_bytes=69
ROUNDTRIP_OK case=binary-bytes key_id=kleidi-kms-plugin_1_1797496457 pt_bytes=256 ct_bytes=389
ROUNDTRIP_OK case=large-64k key_id=kleidi-kms-plugin_1_1797496457 pt_bytes=65534 ct_bytes=87425
NEG_TEST_OK missing_annotations
NEG_TEST_OK wrong_annotation_version
NEG_TEST_OK tampered_ciphertext
NEG_TEST_OK mismatched_keyid
STATUS_FINAL version=v2 healthz=ok key_id=kleidi-kms-plugin_1_1797496457
CONCURRENT_OK workers=16 iters=5
ENCRYPTED key_id=kleidi-kms-plugin_1_1797496457 bytes=69 -> /tmp/kleidi-qa.FvnT7t/vault-cert/v1.json
ENCRYPTED key_id=kleidi-kms-plugin_2_1797496459 bytes=69 -> /tmp/kleidi-qa.FvnT7t/vault-cert/v2.json
DECRYPTED_OK key_id=kleidi-kms-plugin_1_1797496457 plaintext="vault-v1-secret"
DECRYPTED_OK key_id=kleidi-kms-plugin_2_1797496459 plaintext="vault-v2-secret"
bg_renewal=2026-12-17T08:34:18.232Z	info	providers/hvault.go:598	Token renew successful.
degraded_check=STATUS_DEGRADED err=rpc error: code = DeadlineExceeded desc = context deadline exceeded healthz= plugin_running=true
recovered_check=STATUS version=v2 healthz=ok key_id=kleidi-kms-plugin_2_1797496459
uid_log=2026-12-17T08:34:18.741Z	debug	providers/hvault.go:205	Received encrypt request	{"uid": "qa-enc-small-string"}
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
- CLI negative checks (no panics):
  - `rc=1 args=(-listen=://bad-url) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-listen=http://127.0.0.1:8080) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-socket-mode=0777) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-provider=invalid) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`
  - `rc=1 args=(-provider=tpm) msg=	/home/romdalf/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64/src/runtime/proc.go:302`

## Cleanup Verification

- `podman ps -a --filter name=qa`: empty
- Temporary `-qa` images and `/tmp/kleidi-qa.*` scratch directory removed.
