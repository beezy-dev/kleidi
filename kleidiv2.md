# Kleidi v2 Architecture, KMSv2 Compliance Audit & Implementation Plan

> **Status:** 2-Part Delivery Plan — Part 1 (`v1.3.0` hardening — **Completed** @ tag `v1.3.0` / `f10d7ef`, maintenance branch `release-1.3`) & Part 2 (`v2.0` architecture — **Feature Complete** across Phases 1–4 + Helm/Kustomize; VM/hardware validation & `v2.0.0` release cut in progress on `dev/v2` / `v2/helm-kustomize`)  
> **Repository Baseline:** Audit baseline `58b279c` → Part 1 released at `v1.3.0` (`f10d7ef`; QA evidence in [docs/qa/qa-0682827.md](docs/qa/qa-0682827.md))  
> **Companion Document:** [# Kleidi Deployment Strategy Analysis.md](%23%20Kleidi%20Deployment%20Strategy%20Analysis.md)

---

## 1. Executive Summary & 2-Part Goals

Kleidi v1.x successfully established a Kubernetes KMSv2 provider plugin (`k8s.io/kms`) supporting **SoftHSM / PKCS#11** and **HashiCorp Vault Transit** (`k8s` and mTLS `cert` auth), modernized onto **Go `1.27.5`** and **`k8s.io/kms v0.37.4`** with zero Go-module/stdlib CVEs and hardened in **`v1.3.0`** (concurrent `LatestKeyID` sync, Vault rotation sync, `Decrypt` `KeyID` checks, `gosec` 0 issues, CI workflow, and additive Vault mTLS Static Pod manifest).

However, a deep audit of the codebase against the **Kubernetes KMS v2 specification (KEP-3299 / `k8s.io/kms` `apis/v2`)**, current Kubernetes `v1.29–v1.37` ecosystem expectations, and Kleidi's **TPM 2.0 + standalone Linux host-encryption roadmap** reveals remaining structural, lifecycle, and operational gaps.

To deliver immediate stability without delaying architectural work, execution was split into **two parts**:
1. **Part 1 (`v1.3.0` — Completed Non-Breaking Hardening Release):** Backported drop-in concurrency, KMSv2 spec-compliance, static-analysis (`gosec`), unit/race tests, CI, and Vault Static Pod manifest fixes with zero architecture, config-schema, or wire-format changes; released at `v1.3.0` (`f10d7ef`) with maintenance branch `release-1.3`.
2. **Part 2 (`v2.0` — Architectural Evolution, TPM 2.0 Primary Backend & Standalone Linux):** Active on `dev/v2` to decouple cryptographic backends from `k8s.io/kms/pkg/service.GRPCService`, elevate **TPM 2.0 (`github.com/google/go-tpm`)** to a first-class/primary backend with a rigorous **evaluation of replacing HashiCorp Vault and SoftHSM/PKCS#11** (while keeping both `hvault` and `pkcs11` supported in `v2.0`), harden minimal containers, ship `.deb`/`.rpm` `systemd` packaging, and deliver standalone Linux mode.

---

## 2. Current Repository Baseline (`58b279c`)

### 2.1 Toolchain & Direct Dependencies ([go.mod](go.mod))

| Component | Current Version | License | Notes |
| :--- | :--- | :--- | :--- |
| Go Toolchain | `1.27.5` | BSD-3-Clause | Zero known stdlib CVEs in current Grype DB |
| `k8s.io/kms` | `v0.37.4` | Apache-2.0 | Uses standard `google.golang.org/protobuf` (`gogo/protobuf` removed) |
| `github.com/eclipse-keypont/crypto11` | `v1.6.8` | MIT | Migrated from `github.com/ThalesIgnite/crypto11` |
| `github.com/hashicorp/vault/api` | `v1.23.0` | MPL-2.0 | Transit secrets engine & Vault HTTP client |
| `github.com/hashicorp/vault/api/auth/kubernetes` | `v0.12.0` | MPL-2.0 | Kubernetes `ServiceAccount` JWT auth |
| `github.com/hashicorp/vault/api/auth/cert` | `v0.0.0-20261204230153-1dbd3f21bcec` | MPL-2.0 | TLS client certificate (mTLS) auth |
| `go.uber.org/zap` | `v1.28.0` | MIT | Structured logging |
| `google.golang.org/grpc` (indirect) | `v1.86.0` | Apache-2.0 | Underlying gRPC transport |

### 2.2 Codebase, Test Coverage & Artifact Inventory

| Path | Current Role | Test Coverage / Status |
| :--- | :--- | :--- |
| [cmd/kleidi/main.go](cmd/kleidi/main.go) | CLI flag parsing, logger init, stale socket unlink, launches provider | `0.0%` unit test coverage |
| [internal/logger/logger.go](internal/logger/logger.go) | `zap` console logger builder (`Info`/`Debug` level) | `0.0%` unit test coverage |
| [internal/utils/validatevar.go](internal/utils/validatevar.go) | Validates `-listen` (`unix://`), `-provider`, `-configfile` | `0.0%` unit test coverage |
| [internal/utils/startprovider.go](internal/utils/startprovider.go) | Hard-wires providers to `service.NewGRPCService`, signal handling, Vault-only socket watcher | `0.0%` unit test coverage |
| [internal/providers/pkcs11.go](internal/providers/pkcs11.go) | SoftHSM / PKCS#11 AES-GCM provider | `61.5%` pkg coverage (`pkcs11_test.go`, `hauthprovider_test.go`, `hvault_test.go`, `hvaulterr_test.go`) |
| [internal/providers/hvault.go](internal/providers/hvault.go) | Vault Transit client, token TTL check/renewal, retry loop | Tested via `httptest` mock in `hvault_test.go` |
| [internal/providers/hauthprovider.go](internal/providers/hauthprovider.go) | Factory for Vault `k8s` and `cert` auth methods | Tested in `hauthprovider_test.go` |
| [internal/providers/hvaulterr.go](internal/providers/hvaulterr.go) | Regex parser wrapping Vault error strings (`ErrInvalidToken`, `ErrVaultSealed`) | Tested in `hvaulterr_test.go` |
| [internal/providers/tpm2.go](internal/providers/tpm2.go) | Stub (`log.Fatalln`) + commented `go-tpm` notes | Not implemented |
| [Containerfile-kleidi-kms-vault](Containerfile-kleidi-kms-vault) / [Containerfile-kleidi-kms-hsm](Containerfile-kleidi-kms-hsm) | Multi-stage `golang:1.27.5-bookworm` → `quay.io/centos/centos:stream9` (`CGO_ENABLED=1`) | `201 MB` (Vault), `289 MB` (HSM), `267 MB` (Init); root user; CentOS `.el9` vs RHEL `.el9_x` Grype noise |
| [.github/](.github/) | Issue & PR templates only | **No GitHub Actions CI/CD workflows** |

---

## 3. Kubernetes KMS v2 Specification Audit (`k8s.io/kms v0.37.4`)

This audit evaluates Kleidi against `k8s.io/kms@v0.37.4/apis/v2/api.proto`, `k8s.io/kms@v0.37.4/pkg/service/grpc_service.go`, and Kubernetes KMSv2 requirements (`KEP-3299`, `KMSv2KDF`, K8s `1.29–1.37`, `KEP-4192` Storage Version Migrator).

| Spec Area | Kubernetes KMS v2 Requirement | Current Kleidi Behavior | Status |
| :--- | :--- | :--- | :---: |
| **gRPC Transport** | Unix domain socket (`unix://...` or abstract `/@...`), graceful shutdown via `SIGTERM`/`SIGINT`. | [validatevar.go](internal/utils/validatevar.go#L11-L37) enforces `unix://` and supports `/@`. [startprovider.go](internal/utils/startprovider.go#L54-L96) calls `grpcService.Shutdown()`. | ✅ |
| **Socket Permissions** | Restrict Unix socket permissions (e.g. `0600`/`0660`) and clean stale sockets cleanly. | `service.GRPCService.ListenAndServe()` calls `net.Listen("unix", s.addr)` with process umask; Kleidi does not set `os.Chmod` or dedicated directory permissions. | ⚠️ |
| **`Status` Schema** | Return `version: "v2"`, `healthz: "ok"` (or error string when degraded), non-empty `key_id` `< 1 kB`. | Both `pkcs11` and `hvault` return `Version: "v2"`, `Healthz: "ok"`/`"nok"`, `KeyID` `< 1 kB`. | ✅ |
| **`Status` Load & Availability** | Polled every ~1 min (healthy) or ~10 s (unhealthy); **must be low-load** and report degraded `healthz` instead of crashing. | **Vault:** `Status()` runs 4–5 HTTP requests per poll (`GetTransitKey`, `lookup-self`, `encrypt("healthy")`, `decrypt`), and calls `zap.L().Fatal` on invalid TTL/token (`os.Exit(1)`). **PKCS#11:** Hardcodes `Healthz: "ok"` without probing HSM session/key. | ❌ |
| **`Encrypt` Contract** | Ciphertext non-empty & `< 1 kB` (for K8s DEK seeds); `key_id` `< 1 kB`, non-secret, **must match `Status.KeyId`**; distinct inputs yield distinct outputs. | SoftHSM uses fresh random 12-byte GCM nonce per call; Vault Transit generates unique ciphertext per call. **Gap:** Vault `Encrypt()` reads unsynchronized `s.LatestKeyID` (`vault:v2:...` ciphertext can be paired with stale `_1_` `KeyID` until next `Status()` poll). | ⚠️ |
| **`Encrypt` `annotations`** | Optional metadata stored plaintext in `etcd`; keys must be RFC 1123 FQDNs; total size `< 32 kB`. | Both providers set `map[string][]byte{"v2.kleidi.beezy.dev": []byte("1")}` (valid FQDN, well under 32 kB). | ✅ |
| **`Decrypt` Ownership Validation** | Must verify `key_id` and `annotations` match keys/formats owned by this plugin; reject unknown `key_id`s; support decrypting older rotated key versions. | **SoftHSM:** Checks `Annotations` and `req.KeyID == s.keyID` (blocks rotation). **Vault:** Checks `Annotations` only and **ignores `req.KeyID`**, allowing mismatched/foreign `key_id` decryption if ciphertext is valid for the configured Transit key. | ❌ |
| **`uid` Correlation & Tracing** | Use `EncryptRequest.Uid` / `DecryptRequest.Uid` for audit logging; propagate trace context (`W3C Trace Context` / OTel) when present. | Vault logs `uid` only at `Debug` level (`hvault.go:128,165`); SoftHSM ignores `uid` completely (`pkcs11.go:57,81`). No OpenTelemetry interceptor. | ⚠️ |
| **Fail-Closed Semantics** | Reject encrypt/decrypt calls if KMS/HSM is unreachable or errors; never fall back to plaintext. | Both providers return errors on failure (apiserver fallback depends on removing `identity: {}` from `EncryptionConfiguration`). | ✅ |
| **KEK Rotation & `KMSv2KDF`** | Authoritative `Status.KeyId` triggers DEK-seed rotation on change; `KMSv2KDF` derives per-object DEKs locally; `KEP-4192` Storage Version Migrator re-encrypts stored objects. | Verified E2E with Kubernetes `v1.37.0` and Vault Transit rotation (`_1_` → `_2_`). **SoftHSM cannot rotate keys** without re-configuring/restarting and losing access to `_1_` keys. | ⚠️ |
| **Cold-Boot / HA Deployment** | Plugin socket must be available **before** `kube-apiserver` serves requests. | DaemonSet ([dset-kleidi-kms.yaml](configuration/k8s/deploy/dset-kleidi-kms.yaml)) and `k8s`-auth Pod ([vault-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-pod-kleidi-kms.yaml)) deadlock on cold boot; only SoftHSM Static Pod avoids this today. | ❌ |

---

## 4. Prioritized Gap Analysis (P0 – P3)

### P0 — Correctness, Concurrency & Security (Must Fix for v2.0)

1. **Data Race on `hvaultRemoteService.LatestKeyID` ([internal/providers/hvault.go](internal/providers/hvault.go#L137-L250))**
   - `Status()` mutates `s.LatestKeyID = createLatestTransitKeyId(key)` (line 209) while `Encrypt()` reads `s.LatestKeyID` (line 137) on concurrent gRPC goroutines with zero synchronization. Running `go test -race` against concurrent `Status()` + `Encrypt()` calls will trigger a race failure.
   - *Fix:* Guard active key state behind `sync.RWMutex` or `atomic.Pointer[string]` (or better: derive the exact `KeyID` version from the returned Vault ciphertext prefix `vault:v<N>:` matched against a cached key-version→timestamp map).

2. **`KeyID` Skew Window During Vault Key Rotation ([internal/providers/hvault.go](internal/providers/hvault.go#L127-L162))**
   - When a Vault transit key rotates (`v1` → `v2`) between Kubernetes `Status()` polls (up to 60s), Vault `encrypt` immediately returns `vault:v2:...`, while `hvaultRemoteService.Encrypt()` tags `EncryptResponse.KeyID` with the stale `s.LatestKeyID` (`_1_`). In Kubernetes KMSv2, a mismatch between `Status.KeyId` and `EncryptResponse.KeyId` causes `kube-apiserver` to drop the response and mark the plugin unhealthy, or mislabel ciphertext metadata in `etcd`.
   - *Fix:* Parse `vault:v<N>:` from the encrypted ciphertext and refresh `GetTransitKey` if `<N>` is newer than the cached version, ensuring `EncryptResponse.KeyId` always matches the actual KEK version used (and `Status()` reports the same authoritative version).

3. **Missing `req.KeyID` Validation in Vault `Decrypt()` ([internal/providers/hvault.go](internal/providers/hvault.go#L164-L174))**
   - `hvaultRemoteService.Decrypt()` validates `req.Annotations` but never checks `req.KeyID` (unlike `pkcs11RemoteService.Decrypt()`, which enforces `req.KeyID != s.keyID`). KEP-3299 requires plugins to reject unrecognized `key_id` values.
   - *Fix:* Validate `req.KeyID` prefix (`kleidi-kms-plugin_<ver>_<ts>`) against known key versions in `GetTransitKey()` (or at minimum reject empty/malformed/non-matching key IDs).

4. **`zap.L().Fatal` (`os.Exit(1)`) Inside Provider Code ([internal/providers/hvault.go](internal/providers/hvault.go#L48-L318))**
   - `readConfig`, `setupClient`, `NewVaultClientRemoteService`, `fatalOrErr`, and `CheckTokenValidity` call `zap.L().Fatal(...)`, immediately terminating the process without allowing `GRPCService.Shutdown()` to drain in-flight RPCs or allowing `Status()` to report `healthz: "nok"` while recovering via re-login.
   - *Fix:* Return typed errors from provider constructors and RPCs; handle transient token invalidation by re-authenticating (using `s.ClientAuthMethod` under a mutex/singleflight) and surfacing `healthz: "nok"` on `Status()` until healthy. Reserve `Fatal` strictly for unrecoverable startup failures in `cmd/kleidi/main.go`.

5. **Unix Socket Permissions & Directory Hardening ([cmd/kleidi/main.go](cmd/kleidi/main.go#L44-L52))**
   - `k8s.io/kms/pkg/service.GRPCService.ListenAndServe()` creates the Unix socket with default umask, potentially exposing the socket on hostPath `/tmp/kleidi` to unprivileged host processes.
   - *Fix:* Create parent directory with `0700` (or `0750`), apply `os.Chmod(addr, 0600)` (configurable `-socket-mode` e.g. `0600` or `0660` for group-based access in systemd), and consider migrating default socket directory to `/run/kleidi/` (with `/tmp/kleidi` preserved for backwards compatibility).

6. **Unresolved Static Analysis Findings ([results.sarif](results.sarif))**
   - `G407` (High) in [internal/providers/pkcs11.go](internal/providers/pkcs11.go#L70): `gosec` flags `s.aead.Seal(result[nonceSize:nonceSize], result[:nonceSize], ...)` as a false-positive hardcoded nonce pattern. Refactoring to a clean `nonce := make([]byte, nonceSize)` + `s.aead.Seal(nonce, nonce, plaintext, ...)` eliminates the `G407` finding cleanly while remaining idiomatic.
   - `G304` (Medium) in [internal/providers/hvault.go](internal/providers/hvault.go#L55): clean/validate config file path (`filepath.Clean`, `os.Stat` regular-file check) and keep `gosec` clean in CI.

---

### P1 — Spec Compliance, Resilience & Supply Chain

7. **Heavy `Status()` Health Check & Token Renewal Placement ([internal/providers/hvault.go](internal/providers/hvault.go#L201-L243))**
   - Every `Status()` call currently performs `GetTransitKey` + `GetVaultToken` (`lookup-self`) + optional `RenewOwnToken` + `encrypt("healthy")` + `decrypt`. Under degraded states (10s polling across 3+ control-plane nodes), this multiplies Vault traffic and ties token renewal to API server polling.
   - *Fix:* Move Vault token lookup/renewal (and periodic `GetTransitKey` refresh) into a dedicated background `context.Context`-managed goroutine using `vault/api`'s `LifetimeWatcher` / renewal loop; make `Status()` read cached key metadata + lightweight cached health (or a fast `GetTransitKey` check with configurable health-probe interval).

8. **SoftHSM / PKCS#11 Health Checking, Resource Lifecycle & Key Rotation ([internal/providers/pkcs11.go](internal/providers/pkcs11.go#L27-L111))**
   - `Status()` returns hardcoded `Healthz: "ok"` regardless of HSM state; `crypto11.Context` is never closed on shutdown (`ctx.Close()`); and only a single `keyID` (`"kleidi-kms-plugin"`) is supported, making zero-downtime key rotation impossible with a single Kleidi instance.
   - *Fix:* Store `*crypto11.Context` and implement `Close()`; probe HSM slot/key health in `Status()` (cached or lightweight session check); support versioned PKCS#11 key labels (e.g. `kleidi-kms-plugin-v1`, `v2`, or configurable active label + fallback label lookup by `req.KeyID` during `Decrypt()`).

9. **Retry, Context Cancellation & Regex Allocation ([internal/providers/hvault.go](internal/providers/hvault.go#L352-L384), [internal/providers/hvaulterr.go](internal/providers/hvaulterr.go#L78-L102))**
   - `retryVaultOp` sleeps with `time.Sleep(sleepTime)` (ignoring `ctx.Done()` cancellation) and overwrites outer `err` inside the re-login branch (line 367); `WrapVaultError` compiles two `regexp.MustCompile` patterns on every error; `RenewOwnToken` (line 342) wraps payload in `"data": ...` whereas Vault `auth/token/renew-self` expects top-level `increment` / `ttl` or empty body; `createLatestTransitKeyId` uses `fmt.Sprintf("%s", ...)` which relies on `json.Number` instead of type-safe conversion.
   - *Fix:* Use `select { case <-ctx.Done(): ... case <-time.After(backoff): }` with exponential backoff + jitter; hoist package-level compiled regexes; fix `RenewOwnToken` payload (`map[string]any{"increment": fmt.Sprintf("%ds", creation_ttl)}`) and add a unit test against Vault's real `auth/token/renew-self` schema; type-check `latest_version` safely (`json.Number`, `int`, `float64`, `string`).

10. **Container Hardening & Supply Chain**
    - **Vault Container ([Containerfile-kleidi-kms-vault](Containerfile-kleidi-kms-vault)):** Vault provider is pure Go (no C dependencies). Building with `CGO_ENABLED=0` onto `gcr.io/distroless/static-debian12:nonroot` (or `registry.access.redhat.com/ubi9/ubi-micro`) shrinks the image from `201 MB` to ~`25–35 MB`, drops root privileges, and eliminates the 628 CentOS Stream 9 RPM Grype findings.
    - **HSM Container ([Containerfile-kleidi-kms-hsm](Containerfile-kleidi-kms-hsm)):** Requires `CGO_ENABLED=1` + `softhsm` + `opensc`. Evaluate `ubi9/ubi-minimal` (or Debian Slim non-root) + dedicated non-root UID/GID for `/var/lib/softhsm/tokens` and `/tmp/kleidi`.
    - **Multi-arch & Attestations:** Build `linux/amd64` and `linux/arm64` images, attach SPDX SBOMs (`syft`), and sign with Cosign.

11. **GitHub Actions CI/CD (`.github/workflows/`)**
    - No automated CI workflows exist today.
    - *Fix:* Add PR & release workflows running `go vet ./...`, `go test -race -cover ./...`, `gosec`, `grype dir:.` (fail on Critical/High), `CGO_ENABLED=0` + `CGO_ENABLED=1` builds, container builds + `grype docker-archive:` checks, and automated systemd-free E2E tests (`etcd` + `kube-apiserver` + Vault + SoftHSM).

---

### P2 — Architecture, Observability & `systemd` Packaging

12. **Provider Interface Refactor & Lifecycle Unification ([internal/utils/startprovider.go](internal/utils/startprovider.go), [cmd/kleidi/main.go](cmd/kleidi/main.go#L69))**
    - `startSofthsm` and `startHvault` duplicate server startup and signal wiring; `startHvault` has a socket-existence ticker (`os.Stat` calling `zap.L().Fatal`) that `startSofthsm` lacks; and the `debug` parameter is unused inside `startprovider.go`.
    - *Fix:* Introduce a clean `core.Provider` interface (extending `service.Service` with `Name()`, `Close(context.Context) error`, and optional `Reload(context.Context) error`) and a single `server` runner managing graceful shutdown, socket permissions, and optional socket-health watchdog.

13. **Observability (`uid` Logging, Prometheus Metrics, OpenTelemetry)**
    - Add structured `zap.String("uid", uid)` fields in all `Encrypt`/`Decrypt` paths (including `pkcs11`).
    - Expose an optional `-metrics-addr` (e.g., `127.0.0.1:9090/metrics`) with gRPC request counts/latencies, Vault/HSM error rates, active `key_id` version info, and Vault token TTL remaining.
    - Add OpenTelemetry gRPC server interceptor (`go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc`) to propagate `kube-apiserver` W3C Trace Context spans (note: `k8s.io/kms@v0.37.4` already pulls `go.opentelemetry.io/otel` into the module graph).

14. **`systemd` Packaging, Static Pod Manifests & Documentation Sync**
    - Add Static Pod manifest for Vault (`cert` auth) and update [configuration/k8s/kind/kind-vault.yaml](configuration/k8s/kind/kind-vault.yaml) to break the cold-boot deadlock.
    - Add `deploy/systemd/kleidi.service`, `deploy/systemd/init-softhsm.sh` (`ExecStartPre`), `nfpm` / `goreleaser` `.deb` + `.rpm` + tarball builds, and `sd_notify` (`READY=1`) integration.
    - Reconcile [docs/contributing.md](docs/contributing.md#L158-L169) (currently documents non-existent `klog`, `--v`, `--zap-encoder` flags) with actual `-debugmode` `zap` logging, and add unit tests for `cmd/kleidi`, `internal/utils`, and `internal/logger`.

---

### P3 — Standalone Linux Mode & New Backends

15. **TPM 2.0 Provider ([internal/providers/tpm2.go](internal/providers/tpm2.go))**
    - Implement TPM2-backed envelope encryption / key wrapping using Apache-2.0 `github.com/google/go-tpm` (`tpm2` v2 API) against `/dev/tpmrm0`, with persistent SRK handle, NV/file-sealed key persistence, and `swtpm` automated testing.

16. **Standalone Linux Non-KMSv2 API Surface**
    - Design and implement a transport adapter alongside KMSv2 gRPC for host-local consumers (e.g., CLI `kleidi encrypt`/`decrypt`, local HTTP/JSON over Unix socket, or generic gRPC Crypto service) so Linux services and configuration tools can encrypt/decrypt secrets without speaking Kubernetes KMSv2.

17. **Additional Backends & Auth Methods**
    - Vault AppRole auth and dynamic TLS client certificate reload (file watcher / `GetClientCertificate` hook for zero-restart cert rotation).
    - Cloud/Enterprise KMS providers noted in [README.md](README.md#L25-L28) (AWS KMS, Azure Key Vault, GCP KMS, Delinea).

---

## 5. Evaluating TPM 2.0 as a Replacement for Vault & HSM

### 5.1 Motivation & Strategic Value

Completing [internal/providers/tpm2.go](internal/providers/tpm2.go) creates the opportunity to make **TPM 2.0** Kleidi's primary local hardware-backed provider and evaluate whether it can replace **HashiCorp Vault Transit** and **SoftHSM / PKCS#11** for self-hosted Kubernetes control planes and standalone Linux hosts:

- **Silicon Root of Trust with Zero External Infra:** Every modern server, VM (`vTPM`), and industrial/edge node ships with TPM 2.0 (`/dev/tpmrm0`). Keys are protected by the chip's Storage Root Key (SRK) rather than a software token file (`SoftHSM`) or an external Vault cluster.
- **No Cold-Boot Circular Dependency:** Local TPM hardware access requires zero network connectivity, zero ServiceAccount `TokenReview`, and zero external PKI/TLS bootstrap before `kube-apiserver` starts.
- **Pure Go (`CGO_ENABLED=0`) Supply Chain:** Using Apache-2.0 `github.com/google/go-tpm` eliminates `libsofthsm2` / OpenSC C dependencies and CGO container runtime bloat, allowing both `tpm2` and `hvault` to ship in a minimal ~25–35 MB non-root container or a single static Linux binary.
- **Unified Kubernetes + Standalone Linux Story:** A single host-native TPM 2.0 backend protects Kubernetes `etcd` DEK seeds (KMSv2) and host configuration/application secrets alike.

### 5.2 Backend Comparison (`TPM 2.0` vs. `SoftHSM / PKCS#11` vs. `HashiCorp Vault`)

| Dimension | TPM 2.0 (`tpm2`) | SoftHSM / Hardware PKCS#11 | HashiCorp Vault (`hvault`) |
| :--- | :--- | :--- | :--- |
| **Root of Trust** | Silicon SRK + hardware RNG (+ optional PCR policy) | Host filesystem token (SoftHSM) or dedicated HSM card/network appliance | Remote Vault Transit + Vault seal/unseal (Shamir / Auto-Unseal) |
| **Cold-Boot Independence** | Complete (local `/dev/tpmrm0`) | Complete (local token, requires init) | Requires `cert` auth + network Vault up before boot |
| **External Infra Dependency** | None | None (SoftHSM) / HSM appliance | Vault cluster + HA storage + TLS/PKI + auth tokens |
| **Build / Runtime Complexity** | Pure Go (`CGO_ENABLED=0`), tiny binary/container | `CGO_ENABLED=1` + `libsofthsm2` + `opensc` + init step | Pure Go (`CGO_ENABLED=0`) |
| **Multi-Node HA `etcd` Key Sharing** | **Challenge:** SRK is node-local; requires `TPM2_Duplicate`/`TPM2_Import` KEK ceremony | Shared token backup copy (SoftHSM) or shared network HSM | **Native:** Single logical Transit key shared across all control-plane nodes |
| **Zero-Downtime Key Rotation** | Supported via versioned TPM-sealed KEK blobs indexed by `KeyID` | Not supported in v1.x (needs v2 multi-label support) | **Native:** Transit `/rotate` + automatic `KeyID` versioning |
| **Disaster Recovery (Node Loss)** | Requires offline encrypted KEK escrow before node/motherboard failure | Requires SoftHSM token backup or HSM quorum | **Native:** Vault snapshot / Raft backup |
| **Throughput & Latency** | `Status()` `1.40 ms` p50, KMSv2 gRPC full cycle `1.96 ms` p50, in-memory `Encrypt`/`Decrypt` `421 ns`/`244 ns` p50 on discrete `STM ST33KTPM2XSPI` ([docs/tpm2-evaluation.md](docs/tpm2-evaluation.md)) | High (in-process SoftHSM) / High (dedicated HSM) | Network RTT + Vault crypto latency (~1–10 ms LAN) |
| **Central Policy, Leases & Audit** | Local OS permissions / audit logs (`uid`) | Local OS permissions / HSM logs | **Native:** Vault ACL policies, short-lived tokens, audit devices |

### 5.3 Architectural Requirements to Replace Vault & HSM Safely

Before TPM 2.0 can safely replace Vault or HSM in production clusters, the `v2` implementation must satisfy five engineering requirements:

1. **Multi-Node HA Control-Plane Key Distribution (`TPM2_Duplicate` / `TPM2_Import`):**
   - Kubernetes HA control planes run 3+ `kube-apiserver` instances against a shared `etcd` cluster. Because each control-plane node has a distinct TPM SRK, a `v1` node-local generated key on Node A cannot decrypt secrets written by Node B.
   - *Design:* Support two modes:
     - **Node-local mode** (single-node Kubernetes, edge/K3s/MicroShift, standalone Linux hosts): generate a primary or sealed AES-256 KEK directly inside the local TPM.
     - **Cluster/HA mode:** Generate an exportable cluster KEK in bootstrap/admin tooling (or designated seed node), wrap it via `TPM2_Duplicate` against each control-plane node's TPM Endorsement Key (EK) / SRK public key, and import it into each node's TPM via `TPM2_Import` + `TPM2_Load`. All control-plane nodes then share identical key material and identical `KeyID`s (`kleidi-kms-plugin_v<N>_<ts>`) while keeping the private key hardware-bound per node.
2. **Latency & Throughput (`KMSv2KDF` + Sealed AES-GCM KEK):**
   - Kubernetes KMSv2 with `KMSv2KDF` calls `Encrypt`/`Decrypt` only for DEK-seed rotation and cache-miss recovery, well within physical TPM latency (~15–80 ms).
   - *Design:* Seal a 256-bit AES-GCM KEK under the TPM SRK (using `TPM2_Unseal` / `TPM2_RSA_Decrypt` / ECDH key unwrapping) so cryptographic operations remain hardware-gated while payload sizes and KMSv2 throughput constraints stay fast and predictable. Benchmark both direct TPM-unseal-per-call and bounded/policy-gated session modes.
3. **Zero-Downtime Key Rotation & `KeyID` Versioning:**
   - Maintain a versioned key directory (e.g., `/var/lib/kleidi/tpm2/keys/<key_id>.sealed.json`), where `Status()` advertises the active `KeyID` (`kleidi-kms-plugin_v<N>_<ts>`), `Encrypt()` uses the active version, and `Decrypt()` loads and verifies the historical key matching `req.KeyID`.
4. **PCR Binding Policy & Kernel/Firmware Upgrade Safety:**
   - Binding decryption unconditionally to volatile PCRs (e.g., PCR 8/9/10) locks out `etcd` secrets after routine Linux kernel or initrd updates.
   - *Design:* Default to **SRK + `authValue` (non-PCR-brittle)** persistence, with opt-in PCR binding (e.g., Secure Boot PCR 7 or signed `TPM2_PolicyAuthorize` PCR policies) and documented recovery workflows.
5. **Disaster Recovery & Hardware Replacement Escrow:**
   - If a control-plane motherboard/TPM chip fails, secrets in `etcd` become unrecoverable unless key material was escrowed.
   - *Design:* Build `kleidi tpm escrow-export` / `escrow-recover` (encrypted offline backup using operator passphrase or Shamir recovery key) as a mandatory documented step for HA clusters.

#### Control-Plane Rescheduling, HA Join & Backup/Restore Scenarios

Under Kubernetes KMSv2 + `KMSv2KDF`, each `kube-apiserver` talks exclusively to its node-local Kleidi Unix socket while sharing `etcd`, wrapping 32-byte DEK seeds once per key rotation/restart and caching them in memory (`Decrypt()` is invoked only on cache miss, once per unique encrypted seed):

| Scenario | Recommended Setup & Behavior | Recovery / Operational Procedure |
| :--- | :--- | :--- |
| **`kube-apiserver` restarted or rescheduled onto a TPM-joined CP node** | Seamless, zero downtime. Local Kleidi unsealed the shared cluster KEK (`KeyID`) from that node's TPM SRK at boot; `kube-apiserver` warms its DEK seed cache in `< 1 ms` per unique seed. | None (automatic). |
| **`kube-apiserver` rescheduled onto an unjoined or replacement node** | **Fail closed:** set `"autoInit": false` on all joined HA control-plane nodes after initial bootstrap so an unjoined node never mints an unrelated, split-brain KEK. | Run `export-srk` on the new node → `wrap-for-node` (active + still-referenced historical keys) on a surviving peer → `import-bundle` on the new node → start Kleidi, OR run `escrow-recover` if no peer survives. |
| **Live 3-node cluster key rotation (`vN` → `vN+1`)** | Prevents `kube-apiserver` instances from reading a Secret wrapped under `vN+1` before all nodes have `vN+1` unsealed. | Rotate on seed → `wrap-for-node` + `import-bundle` `vN+1` onto Nodes 2 & 3 → restart Kleidi on all 3 nodes → wait for `Status()` poll & re-encryption → export offline escrow for `vN+1` → optionally prune retired KEKs once unreferenced in `etcd` (~212 ms cold-unseal per KEK on discrete ST33K silicon). |
| **Same-TPM disk loss vs. motherboard/TPM failure** | Filesystem `/var/lib/kleidi/tpm2/keys/*.json` blobs are SRK-bound: valid only on the **same** TPM chip. | Restore filesystem backup on same TPM; for different/replacement TPM hardware, restore exclusively from offline PBKDF2-SHA256 + AES-256-GCM escrow (`escrow-recover`). |
| **Dynamic / floating `kube-apiserver` across ephemeral worker pools** | Static per-TPM joins do not follow arbitrary autoscaled nodes unless automated in node bootstrap. | Automate `TPM2_Duplicate`/`TPM2_Import` during provisioning or choose `hvault` (Vault Transit `cert`/`approle`). |

Full step-by-step operator commands live in [docs/tpm2.md](docs/tpm2.md) and [docs/kubernetes.md](docs/kubernetes.md).

### 5.4 Evaluation & Migration Strategy (`v2.0` Keeps Vault & PKCS#11)

- **Non-Breaking Coexistence in `v2.0`:** Both `hvault` and `pkcs11` remain first-class supported backends behind the unified `core.Provider` interface in `v2.0`. Users requiring centralized audit/policy (Vault) or FIPS 140-3 Level 3 hardware HSMs (`pkcs11`) keep full support.
- **Explicit Replacement Go/No-Go Gate (End of `v2.0-beta` / Phase 2):**
  1. Single-node and 3-node simulated HA (`swtpm`) Kubernetes KMSv2 encryption, `KMSv2KDF` round-trips, and KEK rotation pass in automated CI.
  2. Real-hardware `/dev/tpmrm0` benchmarks quantify `Encrypt`/`Decrypt`/`Status` latency and throughput against Vault and SoftHSM.
  3. Node replacement + `TPM2_Duplicate`/`TPM2_Import` join + offline escrow recovery drill succeeds with zero data loss.
  4. OS kernel/package upgrade test confirms PCR policy design does not break decryption on reboot.
- **Phase 2 code-review hardening (implemented):** fsync'd atomic key persistence with rotation rollback, refusal to overwrite or equal-version-displace keys on HA import, stronger escrow passphrase/iteration bounds, `authValueFile`, SRK creation only on `TPM_RC_HANDLE`, non-blocking health probes during rotation, and emulator-transport warnings. Details: [docs/tpm2.md](docs/tpm2.md). Single-VM kernel `/dev/tpmrm0` (vTPM) + `systemd` resilience/DR validation (`RES-01`–`RES-11`) is **completed** on both Ubuntu 26.10 `.deb` ([docs/qa/qa-vm-ubuntu-febc52a.md](docs/qa/qa-vm-ubuntu-febc52a.md), `11/11 PASS`) and Fedora 45 `.rpm` with SELinux `Enforcing` ([docs/qa/qa-vm-fedora-b9559ad.md](docs/qa/qa-vm-fedora-b9559ad.md), `11/11 PASS`, `selinux_denials=0`), and physical discrete silicon TPM 2.0 validation (`HW-01`–`HW-03`) is **completed** zero-reboot on Ubuntu 26.04.1 LTS with `STM ST33KTPM2XSPI` ([docs/qa/qa-hw-tpm-biggy-4c112aa.md](docs/qa/qa-hw-tpm-biggy-4c112aa.md), `3/3 PASS`). Still open: multi-VM cross-TPM HA (`HA-01`–`HA-04`), host TPM passthrough, and physical OS/kernel upgrade + reboot (`HW-04`) tracked in [docs/resilience-dr-test-matrix.md](docs/resilience-dr-test-matrix.md).
- **Post-Evaluation Decision (`v2.1+`):** Based on the Phase 2 evaluation report, decide whether to recommend TPM 2.0 as Kleidi's default standalone/edge backend, document clear "When to keep Vault vs. switch to TPM 2.0" guidance, and evaluate deprecating SoftHSM/PKCS#11 in a future release.

---

## 6. Kleidi v2 Target Architecture

```mermaid
flowchart TB
    subgraph Consumers["Consumers and Transports"]
        K8S["kube-apiserver (KMSv2)"] -->|"gRPC Unix Socket 0600/0660"| ADAPTER_KMS["KMSv2 gRPC Adapter (k8s.io/kms)"]
        LINUX["Linux Host Apps / CLI"] -->|"Unix Socket / Local CLI"| ADAPTER_SA["Standalone Adapter (ADR-1)"]
        PROM["Prometheus / OTel Collector"] -->|"/metrics + W3C Trace"| OBS["Observability (Zap + OTel + Metrics)"]
    end

    subgraph Core["Kleidi Core Runtime (internal/core)"]
        ADAPTER_KMS --> REG["Provider Interface and Lifecycle Manager"]
        ADAPTER_SA --> REG
        OBS -.-> ADAPTER_KMS
        OBS -.-> REG
    end

    subgraph Providers["Cryptographic Providers (internal/providers)"]
        REG --> TPM["TPM 2.0 — Primary Local Backend\n(google/go-tpm, /dev/tpmrm0, HA Duplicate/Import)"]
        REG --> HV["HashiCorp Vault Transit\n(k8s / cert / approle + bg token renewal)"]
        REG --> PK["PKCS#11 / SoftHSMv2\n(eclipse-keypont/crypto11 + multi-key rotation)"]
    end

    subgraph Packaging["Deployment Models"]
        SYS["Native Linux Package (.deb / .rpm)\nsystemd unit + /dev/tpmrm0 (tss group)"]
        SP["Hardened Containers\nCGO_ENABLED=0 distroless (TPM2 + Vault) / HSM"]
    end
```

### Proposed v2 Package Layout

```text
cmd/
  kleidi/
    main.go                  # CLI flags, subcommands (serve / tpm / encrypt / decrypt), sd_notify
internal/
  config/                    # Unified config structs, path sanitization (G304), validation
  core/                      # Provider interface (Encrypt/Decrypt/Status/Close), KeyID & error types
  observability/             # zap logger, uid middleware, Prometheus metrics, OTel interceptor
  server/
    kmsv2/                   # k8s.io/kms v2 gRPC adapter, socket perms (0600/0660), graceful stop
    standalone/              # Non-KMSv2 local API / CLI adapter (Phase 4)
  providers/
    tpm2/                    # Primary local backend: go-tpm SRK, versioned sealed KEKs, Duplicate/Import, escrow
    hvault/                  # Vault client, auth methods, bg LifetimeWatcher, Transit multi-version cache
    pkcs11/                  # crypto11 context, HSM health probe, multi-label rotation
deploy/
  systemd/                   # kleidi.service (/dev/tpmrm0 / tss access), init-softhsm.sh, sysusers/tmpfiles
  k8s/                       # Hardened Static Pod manifests (TPM2, Vault cert-auth, SoftHSM), DaemonSet
```

---

## 7. Two-Part Delivery & Release Plan

### Part 1 — `v1.3.0` Hardening & Maintenance Release (**Completed** @ `f10d7ef`)

- **Delivered:** `feat/v1.3.0-hardening` merged into `main` (`f10d7ef`), annotated tag `v1.3.0` pushed, maintenance branch `release-1.3` created (per [docs/security.md](docs/security.md#L24-L30)), and `vault-v1.3.0` / `hsm-v1.3.0` / `kleidi-kms-init:hsm-v1.3.0` (+ `*-latest`) images pushed to `ghcr.io`. Full E2E QA and `gosec` verification recorded in [docs/qa/qa-0682827.md](docs/qa/qa-0682827.md).

#### Tier 1 — Drop-In Code Backports (Completed)
1. **Fix `LatestKeyID` data race** ([internal/providers/hvault.go](internal/providers/hvault.go)): protected `s.LatestKeyID` with `keyMu sync.RWMutex` (`getLatestKeyID`/`setLatestKeyID`).
2. **Prevent `KeyID` skew on Vault rotation** ([internal/providers/hvault.go](internal/providers/hvault.go)): parses `vault:v<N>:` from encrypt responses and refreshes `GetTransitKey()` when `<N>` advances.
3. **Validate `req.KeyID` in Vault `Decrypt()`** ([internal/providers/hvault.go](internal/providers/hvault.go)): rejects empty or malformed `req.KeyID` (`isValidVaultKeyID`).
4. **Fix `RenewOwnToken` payload** ([internal/providers/hvault.go](internal/providers/hvault.go)): sends top-level `{"increment": "<ttl>s"}`.
5. **Fix `retryVaultOp` cancellation & `err` shadowing** ([internal/providers/hvault.go](internal/providers/hvault.go)): uses `ctx.Done()` timer `select` and renames inner `loginErr`.
6. **Nil-safe `createLatestTransitKeyId`** ([internal/providers/hvault.go](internal/providers/hvault.go)): added `formatVaultValue`/`parseVaultInt`.
7. **Hoist `WrapVaultError` regexes** ([internal/providers/hvaulterr.go](internal/providers/hvaulterr.go)): hoisted `vaultErrRegex` and `vaultNamespaceRegex` to package-level vars.
8. **Resolve `gosec` `G407` & `G304`** ([internal/providers/pkcs11.go](internal/providers/pkcs11.go), [internal/providers/hvault.go](internal/providers/hvault.go)): explicit `nonce` slice in `Seal`, `filepath.Clean` + directory check (`#nosec G304`); `gosec@v2.30.0` reports `0` issues.
9. **Add structured `uid` logging & CLI nil-panic fix** ([internal/providers/pkcs11.go](internal/providers/pkcs11.go), [internal/providers/hvault.go](internal/providers/hvault.go), [internal/utils/validatevar.go](internal/utils/validatevar.go)): `zap.String("uid", uid)` across both providers and nil-safe `url.Parse` error return.

#### Tier 2 — Non-Code, Testing & CI Additions (Completed)
1. **Expanded unit & race tests:** [internal/logger/logger_test.go](internal/logger/logger_test.go) (`100.0%`), [internal/utils/validatevar_test.go](internal/utils/validatevar_test.go) (`32.8%`), and concurrency/rotation/cancellation tests in [internal/providers/hvault_test.go](internal/providers/hvault_test.go) (`66.9%`).
2. **PR & push CI workflow:** Added [.github/workflows/ci.yml](.github/workflows/ci.yml) (`go vet`, `gosec@v2.30.0`, `go test -race -v -cover`, CGO build, Grype scans) and `make gosec` in [Makefile](Makefile).
3. **Manifest & doc sync:** Added [vault-static-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-static-pod-kleidi-kms.yaml) and updated [README.md](README.md), [docs/contributing.md](docs/contributing.md), [docs/vault.md](docs/vault.md), and [docs/security.md](docs/security.md).

---

### Part 2 — `v2.0` Architectural Evolution, TPM 2.0 Primary Backend & Standalone Linux

- **Branching & Go Module Strategy:** Active on `dev/v2` (branched off `v1.3.0` / `f10d7ef`). Land phased feature branches (`v2/phase-1-core-provider`, `v2/phase-2-tpm2-primary`, `v2/phase-3-systemd-containers`, `v2/phase-4-standalone-linux`) while maintaining `release-1.3` for `v1.3.x` CVE patches. Update `go.mod` to `module github.com/beezy-dev/kleidi/v2` when cutting `v2.0.0`, then merge `dev/v2` → `main`.

#### Phase 1 — Core Provider Abstraction & KMSv2 Resilience (`v2.0-alpha`, `v2/phase-1-core-provider`, **Implemented**)
- Introduce `core.Provider` interface and refactor [internal/utils/startprovider.go](internal/utils/startprovider.go) (single server runner, consistent socket watchdog, active `-debugmode` wiring, explicit `0600`/`0660` socket permissions).
- Replace `zap.L().Fatal` inside `hvault` with typed errors and degraded `healthz: "nok"` reporting; move token renewal into a background `LifetimeWatcher` loop; make `Status()` lightweight and non-fatal.
- Enhance `pkcs11` provider: store/close `crypto11.Context`, implement real HSM health checks in `Status()`, support multi-key label rotation (`Encrypt` with active key, `Decrypt` by `req.KeyID`).
- Add Prometheus `/metrics` and OpenTelemetry gRPC trace propagation (`otelgrpc`).
- **QA Gate:** Race-stress unit tests, KMSv2 gRPC contract suite, and `kube-apiserver` + `etcd` E2E encryption + key rotation for both Vault and SoftHSM.

#### Phase 2 — TPM 2.0 First-Class Provider & Vault/HSM Replacement Evaluation (`v2.0-beta`, `v2/phase-2-tpm2-primary`, **Implemented**)
- Implement `internal/providers/tpm2` using Apache-2.0 `github.com/google/go-tpm` (`CGO_ENABLED=0`) against `/dev/tpmrm0` (replacing stubs in [internal/providers/tpm2.go](internal/providers/tpm2.go)):
  - SRK persistence, hardware-backed sealed AES-GCM KEK management, real `Status()` TPM health/readiness check, and versioned key rotation (`Encrypt` active `KeyID`, `Decrypt` by `req.KeyID`).
  - Default non-PCR-brittle policy (`SRK + authValue`) with opt-in Secure Boot PCR 7 / `TPM2_PolicyAuthorize` support (ADR-8).
  - Multi-node HA control-plane tooling (`TPM2_Duplicate` / `TPM2_Import` cluster KEK distribution) and offline encrypted DR escrow export/recover CLI helpers (ADR-7).
- Build automated `swtpm` + Kubernetes KMSv2 E2E CI suite (single-node + 3-node simulated HA rotation + node-loss recovery test) and execute real-hardware TPM latency/throughput benchmarks vs. Vault and SoftHSM.
- Produce a **Vault & HSM Replacement Evaluation Report** (Section 5.4 exit gate) documenting migration guides (`Vault`/`SoftHSM` → `TPM 2.0`) and trade-offs.
- **QA Gate:** All 4 Section 5.4 evaluation criteria pass under `go test -race` + `swtpm` + K8s `etcd`/`kube-apiserver` E2E.

#### Phase 3 — `systemd` Foundation, Hardened Containers & Release CI/CD (`v2.0-rc`, `v2/phase-3-systemd-containers`, **Implemented**)
- Added zero-dependency `systemd` `sd_notify` (`READY=1`, `STOPPING=1`) in [internal/systemd/notify.go](internal/systemd/notify.go) wired into [internal/server/kmsv2/server.go](internal/server/kmsv2/server.go), plus `//go:build cgo` / `!cgo` build separation in [internal/providers/pkcs11.go](internal/providers/pkcs11.go) and [internal/providers/pkcs11_nocgo.go](internal/providers/pkcs11_nocgo.go).
- Added [deploy/systemd/kleidi.service](deploy/systemd/kleidi.service) (including `tss` group / `/dev/tpmrm0` access, `Type=notify`), [deploy/systemd/init-softhsm.sh](deploy/systemd/init-softhsm.sh) (`ExecStartPre` drop-in), `sysusers`/`tmpfiles` configs, [deploy/packaging/nfpm.yaml](deploy/packaging/nfpm.yaml), [.goreleaser.yaml](.goreleaser.yaml), and [scripts/build-packages.sh](scripts/build-packages.sh) (`make pkg`) for `.deb`, `.rpm`, and immutable-OS `.tar.gz`.
- Split & hardened OCI images (`User=65532:65532`): `CGO_ENABLED=0` distroless image ([Containerfile-kleidi-kms-pure](Containerfile-kleidi-kms-pure) / [Containerfile-kleidi-kms-vault](Containerfile-kleidi-kms-vault), ~21 MB) serving both **TPM 2.0** and **Vault**, plus hardened non-root `debian:bookworm-slim` images for SoftHSM ([Containerfile-kleidi-kms-hsm](Containerfile-kleidi-kms-hsm) & [configuration/kleidi-init/Containerfile](configuration/kleidi-init/Containerfile)) and hardened Static Pod manifests in [deploy/k8s/](deploy/k8s/).
- Extended [.github/workflows/ci.yml](.github/workflows/ci.yml) and added [.github/workflows/release.yml](.github/workflows/release.yml): multi-arch (`amd64`/`arm64`) OCI images, `syft` SPDX SBOM, keyless OIDC Cosign signing, `ubuntu-latest` `systemd` + `swtpm` `.deb` verification, and Grype container scans.
- **QA Gate:** `grype docker-archive:` reports 0 Critical/High fixed CVEs across all OCI images; `CGO_ENABLED=0` + `CGO_ENABLED=1` builds, `.deb`/`.rpm`/`.tar.gz` packaging, pure-Go TPM 2.0 distroless container, `sd_notify`, and K8s KMSv2 E2E all pass cleanly.

#### Phase 4 — Standalone Linux Mode & `v2.0 GA` (`v2/phase-4-standalone-linux`, **Implemented**)
- Added the standalone Linux gRPC API ([api/crypto/v1/crypto.proto](api/crypto/v1/crypto.proto), `kleidi.crypto.v1.CryptoService`), [internal/server/crypto/server.go](internal/server/crypto/server.go), selectable daemon modes (`-mode=kmsv2|standalone|both`), and CLI subcommands (`status`, `encrypt`, `decrypt` in [internal/utils/crypto_cmd.go](internal/utils/crypto_cmd.go)) supporting daemon Unix socket and direct provider modes across `tpm2`, `hvault`, and `softhsm`.
- Added Vault dynamic TLS client certificate reload ([internal/providers/tls_reload.go](internal/providers/tls_reload.go), `GetClientCertificate` + idle connection closing) and optional AppRole auth (`"authmethod": "approle"` in [internal/providers/hauthprovider.go](internal/providers/hauthprovider.go)).
- Bumped `go.mod` module path to `github.com/beezy-dev/kleidi/v2`, added [docs/standalone.md](docs/standalone.md), [docs/migration-v2.md](docs/migration-v2.md), and [configuration/kleidi/vault-approle-config.json](configuration/kleidi/vault-approle-config.json), and updated [scripts/generate-notice.sh](scripts/generate-notice.sh).
- Added Kubernetes packaging for `v2.0`: Helm v3 chart ([deploy/charts/kleidi/](deploy/charts/kleidi/)) supporting `daemonset` and `staticPod` profiles with strict JSON schema & cold-boot `configMap`/`secret` guards, modular Kustomize v5 base & 9 overlays ([deploy/kustomize/](deploy/kustomize/)), automated manifest verification ([scripts/qa/test-k8s-manifests.sh](scripts/qa/test-k8s-manifests.sh) / `make test-k8s`), OCI chart publishing in [.github/workflows/release.yml](.github/workflows/release.yml), and [docs/kubernetes.md](docs/kubernetes.md).
- Added GitHub Pages docs & signed package feeds (`https://kleidi.beezy.dev`): custom Lip Gloss terminal site ([site/](site/)) covering **`v2.x`** (`v2.0.0`) and **`v1.x`** (`v1.3.x` maintenance) documentation, GPG-signed static APT & RPM repository builder ([scripts/packaging/build-pkg-repo.sh](scripts/packaging/build-pkg-repo.sh)), [`.github/workflows/pages.yml`](.github/workflows/pages.yml), `site-and-pkg-repo` CI checks, and `release-pkg-repo` in [.github/workflows/release.yml](.github/workflows/release.yml) (see ADR-9).
- **QA Gate:** Full 8-phase E2E QA (`make qa`), Helm & Kustomize matrix validation (`make test-k8s`), docs site & APT/RPM repo validation (`make test-site`), `CGO_ENABLED=0` & `-race` tests, `gosec` (`Issues: 0`), `grype`, Kubernetes `v1.37.0` KMSv2 regression, standalone Linux CLI/daemon, Vault AppRole & live mTLS cert rotation, Ubuntu `.deb` single-VM QA ([docs/qa/qa-vm-ubuntu-febc52a.md](docs/qa/qa-vm-ubuntu-febc52a.md)), Fedora 45 `.rpm` + SELinux Enforcing single-VM QA ([docs/qa/qa-vm-fedora-b9559ad.md](docs/qa/qa-vm-fedora-b9559ad.md)), and physical discrete silicon `STM ST33KTPM2XSPI` QA ([docs/qa/qa-hw-tpm-biggy-4c112aa.md](docs/qa/qa-hw-tpm-biggy-4c112aa.md)) all pass cleanly.

#### `v2.0.0` Release Readiness Checklist
- [x] Phases 1–4 engineering deliverables (`core.Provider`, TPM 2.0, `systemd`/packaging/containers, standalone Linux CLI/gRPC, Vault AppRole & dynamic TLS reload, Helm chart, Kustomize overlays)
- [x] Signed APT/RPM GitHub Pages repo & `v1.x`/`v2.x` user docs (`https://kleidi.beezy.dev`; DNS verified — add `GPG_PRIVATE_KEY` & `GPG_PASSPHRASE` Actions secrets and set GitHub Pages source to `gh-pages`)
- [x] CI verification (`go vet`, `gosec`, `-race` unit/integration tests, `tpm2-e2e`, `systemd` + `swtpm` `.deb`, GoReleaser snapshot dry-run, hardened container Grype scans, Helm & Kustomize matrix, `site` & GPG-signed APT/RPM check)
- [x] Single-VM `.deb` (Ubuntu 26.10, AppArmor) & `.rpm` (Fedora 45, SELinux Enforcing) + kernel `/dev/tpmrm0` (vTPM) resilience & DR suites (`RES-01`–`RES-11`: [Ubuntu report](docs/qa/qa-vm-ubuntu-febc52a.md), [Fedora report](docs/qa/qa-vm-fedora-b9559ad.md))
- [ ] Multi-VM cross-TPM HA (`HA-01`–`HA-04` in [docs/resilience-dr-test-matrix.md](docs/resilience-dr-test-matrix.md))
- [x] Physical discrete hardware TPM 2.0 validation & silicon benchmarks (`HW-01`–`HW-03`: [STM ST33KTPM2XSPI report](docs/qa/qa-hw-tpm-biggy-4c112aa.md) & [docs/tpm2-evaluation.md](docs/tpm2-evaluation.md))
- [ ] Host TPM passthrough & physical OS/kernel upgrade + reboot verification (`HW-04`)
- [ ] Pre-release tag validation (`v2.0.0-rc.1` exercising tag-triggered [.github/workflows/release.yml](.github/workflows/release.yml)), merge `dev/v2` → `main`, and cut signed GA tag `v2.0.0`

#### Phase 5 — Ecosystem Extensions (`v2.1+`, future)
- Cloud KMS backends (AWS KMS, Azure Key Vault, GCP KMS) and Delinea integration.
- Evaluate SoftHSM/Vault deprecation or default-backend promotion based on Phase 2 evaluation outcomes and community adoption.

---

## 8. Architectural Decision Records (ADRs) Requiring Maintainer Confirmation

| ID | Decision | Options | Recommendation |
| :--- | :--- | :--- | :--- |
| **ADR-1** | **Standalone Linux API Surface** | (a) Local gRPC (`kleidi.crypto.v1`) + CLI subcommands; (b) Local HTTP/REST over Unix socket; (c) D-Bus | **(a) Local gRPC + CLI subcommands (`kleidi encrypt`/`decrypt`):** Reuses gRPC stack, supports binary payloads cleanly, and exposes trivial CLI UX for scripts/systemd units. |
| **ADR-2** | **Pure-Go Container Runtime Base (`TPM 2.0` & `Vault`)** | (a) `gcr.io/distroless/static-debian13:nonroot` (`CGO_ENABLED=0`); (b) `registry.access.redhat.com/ubi9/ubi-micro`; (c) Keep `centos:stream9` | **(a) Distroless nonroot (`65532:65532`):** ~21 MB pure-Go image serves both **TPM 2.0** and **Vault** with 0 OS package CVEs (`debian:bookworm-slim` non-root used for CGO `SoftHSM`). |
| **ADR-3** | **Vault Cold-Boot Auth Guidance** | (a) Static Pod + mTLS `cert` auth as default; (b) Keep `k8s` auth DaemonSet as secondary option for managed control planes | **(a) Static Pod / `systemd` + `cert` auth** as primary recommendation for self-hosted control planes; retain `k8s` auth for managed/external control-plane setups. |
| **ADR-4** | **PKCS#11 Multi-Key Rotation** | (a) Config-driven active + legacy `keyLabels` list (`keyID` = label or `label_version`); (b) Two side-by-side Kleidi sockets in `EncryptionConfiguration` | **(a) Config-driven active + legacy `keyLabels`:** Enables single-instance zero-downtime rotation via `EncryptionConfiguration` automatic reload / KMSv2 `Status.KeyId`. |
| **ADR-5** | **TPM 2.0 Go Library** | (a) `github.com/google/go-tpm` (Apache-2.0); (b) `github.com/canonical/go-tpm2` (LGPL/MPL) | **(a) `github.com/google/go-tpm`:** Matches repository Apache-2.0 license policy cleanly and compiles with `CGO_ENABLED=0`. |
| **ADR-6** | **Vault `Status()` Probe Strategy** | (a) Background key/token loop + cached status (optional periodic crypto self-test); (b) Live `GetTransitKey` on every `Status()` call | **(a) Background watcher + lightweight `GetTransitKey`:** Satisfies KMSv2 low-load requirement while detecting sealed/unreachable Vault within one poll interval. |
| **ADR-7** | **TPM 2.0 Multi-Node HA Key Distribution & DR Escrow** | (a) `TPM2_Duplicate`/`TPM2_Import` shared cluster KEK + encrypted offline escrow; (b) Single-node/edge TPM only (require Vault for HA); (c) External KMS + local TPM hybrid | **(a) `TPM2_Duplicate`/`TPM2_Import` + offline DR escrow:** Enables TPM 2.0 to replace Vault/HSM even on 3-node HA control planes while protecting against node/hardware loss. |
| **ADR-8** | **TPM 2.0 PCR Binding Policy** | (a) Default SRK + `authValue` with opt-in Secure Boot PCR 7 / `TPM2_PolicyAuthorize`; (b) Hardcoded full-boot PCR (`0+7+8+9`) binding | **(a) Default SRK + `authValue` (opt-in PCR 7 / `PolicyAuthorize`):** Prevents routine OS kernel/initrd updates from breaking `etcd` secret decryption on reboot. |
| **ADR-9** | **Linux `.deb` / `.rpm` Package Distribution** | (a) GitHub Release assets only; (b) GPG-signed GitHub Pages static `apt`/`rpm` repo (`apt-ftparchive` + `createrepo_c`) + user docs at `https://kleidi.beezy.dev`; (c) Cloudsmith/Packagecloud OSS repo | **(b) GPG-signed GitHub Pages repo (`https://kleidi.beezy.dev`) for `v2.0.0`:** Implemented via `site/`, `scripts/packaging/build-pkg-repo.sh`, `pages.yml`, and `release-pkg-repo` in `release.yml`, keeping all packages, signatures, and docs inside GitHub alongside Release assets. |
