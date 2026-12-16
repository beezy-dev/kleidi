# Kleidi v2 Architecture, KMSv2 Compliance Audit & Implementation Plan

> **Status:** 2-Part Delivery Plan — Part 1 (`v1.3.0` hardening, active branch `feat/v1.3.0-hardening`) & Part 2 (`v2.0` architecture)  
> **Repository Baseline:** Commit `58b279c` (`v1.2.0` + dependency/CVE/QA maintenance)  
> **Companion Document:** [# Kleidi Deployment Strategy Analysis.md](%23%20Kleidi%20Deployment%20Strategy%20Analysis.md)

---

## 1. Executive Summary & 2-Part Goals

Kleidi v1.x successfully established a Kubernetes KMSv2 provider plugin (`k8s.io/kms`) supporting **SoftHSM / PKCS#11** and **HashiCorp Vault Transit** (`k8s` and mTLS `cert` auth), recently modernized onto **Go `1.27.5`** and **`k8s.io/kms v0.37.4`** with zero Go-module/stdlib CVEs.

However, a deep audit of the codebase against the **Kubernetes KMS v2 specification (KEP-3299 / `k8s.io/kms` `apis/v2`)**, current Kubernetes `v1.29–v1.37` ecosystem expectations, and Kleidi's **standalone Linux host-encryption roadmap** reveals structural, concurrency, protocol-compliance, and operational gaps.

To deliver immediate stability without delaying architectural work, execution is split into **two parts**:
1. **Part 1 (`v1.3.0` — Non-Breaking Hardening Release):** Backport drop-in concurrency, KMSv2 spec-compliance, static-analysis, test, and CI fixes onto `feat/v1.3.0-hardening` with zero architecture, config-schema, or wire-format changes, merge to `main`, tag `v1.3.0`, and fork `release-1.3`.
2. **Part 2 (`v2.0` — Architectural Evolution & Standalone Linux):** Branch `dev/v2` off `v1.3.0` to decouple cryptographic backends (`hvault`, `pkcs11`, `tpm2`) from `k8s.io/kms/pkg/service.GRPCService`, harden minimal containers, ship `.deb`/`.rpm` `systemd` packaging, and deliver TPM 2.0 + standalone Linux support.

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

## 5. Kleidi v2 Target Architecture

```mermaid
flowchart TB
    subgraph Consumers["Consumers & Transports"]
        K8S["kube-apiserver (KMSv2)"] -->|gRPC over Unix Socket 0600/0660| ADAPTER_KMS["KMSv2 gRPC Adapter (k8s.io/kms/pkg/service)"]
        LINUX["Linux Host Apps / CLI"] -->|Unix Socket / Local CLI| ADAPTER_SA["Standalone Adapter (ADR-1)"]
        PROM["Prometheus / OTel Collector"] -->|/metrics + W3C Trace| OBS["Observability (Zap + OTel + Metrics)"]
    end

    subgraph Core["Kleidi Core Runtime (internal/core)"]
        ADAPTER_KMS --> REG["Provider Interface & Lifecycle Manager"]
        ADAPTER_SA --> REG
        OBS -.-> ADAPTER_KMS
        OBS -.-> REG
    end

    subgraph Providers["Cryptographic Providers (internal/providers)"]
        REG --> HV["HashiCorp Vault Transit\n(k8s / cert / approle + bg token renewal)"]
        REG --> PK["PKCS#11 / SoftHSMv2\n(eclipse-keypont/crypto11 + multi-key rotation)"]
        REG --> TPM["TPM 2.0\n(google/go-tpm via /dev/tpmrm0)"]
    end

    subgraph Packaging["Deployment Models"]
        SP["Static Pod (/etc/kubernetes/manifests)\nHardened distroless / ubi9-minimal"]
        SYS["Native Linux Package (.deb / .rpm)\nsystemd unit + ExecStartPre"]
    end
```

### Proposed v2 Package Layout

```text
cmd/
  kleidi/
    main.go                  # CLI flags, config validation, mode dispatch, signal/sd_notify lifecycle
internal/
  config/                    # Unified config structs, path sanitization (G304), validation
  core/                      # Provider interface (Encrypt/Decrypt/Status/Close), KeyID & error types
  observability/             # zap logger, uid middleware, Prometheus metrics, OTel interceptor
  server/
    kmsv2/                   # k8s.io/kms v2 gRPC adapter, socket perms (0600/0660), graceful stop
    standalone/              # Non-KMSv2 local API / CLI adapter (Phase 3)
  providers/
    hvault/                  # Vault client, auth methods, bg LifetimeWatcher, Transit multi-version cache
    pkcs11/                  # crypto11 context, HSM health probe, multi-label rotation
    tpm2/                    # go-tpm SRK/sealed key provider (Phase 3)
deploy/
  systemd/                   # kleidi.service, init-softhsm.sh, sysusers/tmpfiles configs
  k8s/                       # Hardened Static Pod manifests (Vault cert-auth, SoftHSM), DaemonSet
```

---

## 6. Two-Part Delivery & Release Plan

### Part 1 — `v1.3.0` Hardening & Maintenance Release (Zero Architecture Changes)

- **Branching & Release Flow:** `feat/v1.3.0-hardening` (off `main` @ `58b279c`) → DCO-signed PR/merge (`git commit -s`) into `main` → annotated tag `v1.3.0` → cut `release-1.3` maintenance branch (per [docs/security.md](docs/security.md#L24-L30)) → publish `v1.3.0` + `latest` OCI images.

#### Tier 1 — Drop-In Code Backports (100% Backwards-Compatible)
1. **Fix `LatestKeyID` data race** ([internal/providers/hvault.go](internal/providers/hvault.go#L137-L250)): protect `s.LatestKeyID` with `sync.RWMutex` or `atomic.Pointer[string]` for concurrent `Status()` and `Encrypt()` calls.
2. **Prevent `KeyID` skew on Vault rotation** ([internal/providers/hvault.go](internal/providers/hvault.go#L127-L162)): parse `vault:v<N>:` from Vault encrypt responses and refresh `GetTransitKey()` when `<N>` advances ahead of cached `LatestKeyID`.
3. **Validate `req.KeyID` in Vault `Decrypt()`** ([internal/providers/hvault.go](internal/providers/hvault.go#L164-L174)): reject empty or malformed `req.KeyID` (must match `kleidi-kms-plugin_<ver>_...`), preserving compatibility with all existing v1/v2 `etcd` payloads.
4. **Fix `RenewOwnToken` payload** ([internal/providers/hvault.go](internal/providers/hvault.go#L337-L350)): send top-level `{"increment": "<ttl>s"}` expected by Vault `auth/token/renew-self` instead of nested `{"data": ...}`.
5. **Fix `retryVaultOp` cancellation & `err` shadowing** ([internal/providers/hvault.go](internal/providers/hvault.go#L352-L384)): replace `time.Sleep` with `select` on `ctx.Done()` / `time.After`, and rename the inner `Login` `err` so it cannot shadow the outer retry error.
6. **Nil-safe `createLatestTransitKeyId`** ([internal/providers/hvault.go](internal/providers/hvault.go#L271-L281)): safely stringify `latest_version` and key timestamp without risking `%!s(<nil>)`.
7. **Hoist `WrapVaultError` regexes** ([internal/providers/hvaulterr.go](internal/providers/hvaulterr.go#L78-L102)): move both `regexp.MustCompile` patterns to package-level variables.
8. **Resolve `gosec` `G407` & `G304`** ([internal/providers/pkcs11.go](internal/providers/pkcs11.go#L58-L78), [internal/providers/hvault.go](internal/providers/hvault.go#L54-L68)): allocate an explicit `nonce` slice before `s.aead.Seal` (identical `nonce || ciphertext || tag` wire format) and apply `filepath.Clean` + regular-file validation on `configFilePath`.
9. **Add structured `uid` logging** ([internal/providers/pkcs11.go](internal/providers/pkcs11.go#L57-L103), [internal/providers/hvault.go](internal/providers/hvault.go#L128-L165)): log `zap.String("uid", uid)` consistently across both providers.

#### Tier 2 — Non-Code, Testing & CI Additions
1. **Expand unit & concurrency tests:** add unit tests for [internal/utils/validatevar.go](internal/utils/validatevar.go) and [internal/logger/logger.go](internal/logger/logger.go), plus concurrent `-race` tests covering Vault `Status()` + `Encrypt()` + rotation + `RenewOwnToken`.
2. **Add PR CI workflow:** create `.github/workflows/ci.yml` running `go vet ./...`, `go test -race -cover ./...`, `CGO_ENABLED=1 go build`, `gosec`, and `grype dir:.`.
3. **Manifest & doc hygiene:** add an additive Vault `cert`-auth Static Pod manifest (leaving existing manifests intact), sync [docs/contributing.md](docs/contributing.md#L158-L169) with actual `zap` flags (`-debugmode`), and optionally relocate planning docs under `docs/planning/` before tagging.

#### Deferred Out of `v1.3.0` (Reserved for Part 2)
- `core.Provider` abstraction refactor in [internal/utils/startprovider.go](internal/utils/startprovider.go), removing `zap.L().Fatal` and moving Vault `Status()` health/token renewal to background loops, Unix socket `0600` chmod / non-root distroless container base changes, PKCS#11 multi-key rotation, Prometheus/OTel instrumentation, `systemd` packaging, and TPM 2.0.

- **`v1.3.0` Release QA Gate:** `go vet ./...`, `go test -race -cover ./...`, `gosec ./...` (0 findings), `grype dir:.` (0 Go CVEs), production container builds, and end-to-end KMSv2 verification.

---

### Part 2 — `v2.0` Architectural Evolution & Standalone Linux Roadmap

- **Branching & Go Module Strategy:** Branch `dev/v2` off `v1.3.0` and land phased feature branches (`v2/phase-1-core-provider`, `v2/phase-2-systemd-containers`, `v2/phase-3-tpm2-standalone`) while maintaining `release-1.3` for `v1.3.x` CVE patches. Update `go.mod` to `module github.com/beezy-dev/kleidi/v2` (Go Semantic Import Versioning) when tagging `v2.0.0`, then merge `dev/v2` → `main`.

#### Phase 1 — Core Provider Abstraction & KMSv2 Resilience (`v2.0-alpha`, ~1–2 weeks)
- Introduce `core.Provider` interface and refactor [internal/utils/startprovider.go](internal/utils/startprovider.go) (single server runner, consistent socket watchdog, active `-debugmode` wiring, explicit `0600`/`0660` socket permissions).
- Replace `zap.L().Fatal` inside `hvault` with typed errors and degraded `healthz: "nok"` reporting; move token renewal into a background `LifetimeWatcher` loop; make `Status()` lightweight and non-fatal.
- Enhance `pkcs11` provider: store/close `crypto11.Context`, implement real HSM health checks in `Status()`, support multi-key label rotation (`Encrypt` with active key, `Decrypt` by `req.KeyID`).
- Add Prometheus `/metrics` and OpenTelemetry gRPC trace propagation (`otelgrpc`).
- **QA Gate:** Race-stress unit tests, KMSv2 gRPC contract suite, and `kube-apiserver` + `etcd` E2E encryption + key rotation for both Vault and SoftHSM.

#### Phase 2 — Container Hardening, Release CI/CD & `systemd` Foundation (`v2.0-beta`, ~2 weeks)
- Split container builds: `CGO_ENABLED=0` distroless/`ubi9-micro` non-root image for Vault (`~30 MB`), `ubi9-minimal` non-root image for SoftHSM/HSM.
- Extend `.github/workflows/`: multi-arch (`amd64`/`arm64`) OCI images, `syft` SPDX SBOM, Cosign signing, and systemd-free K8s KMSv2 E2E job.
- Add `deploy/systemd/kleidi.service`, `ExecStartPre` SoftHSM initialization script, `sd_notify`, and `.goreleaser.yaml` / `nfpm` config for `.deb`, `.rpm`, and immutable-OS tarballs.
- **QA Gate:** `grype docker-archive:` reports 0 Critical/High fixed CVEs across all OCI images; `.deb`/`.rpm` install and `systemctl` lifecycle verified in VM/container systemd testbed.

#### Phase 3 — Standalone Linux Mode & TPM 2.0 Provider (`v2.0 GA`, ~4–6 weeks)
- Implement `internal/providers/tpm2` using `github.com/google/go-tpm` (Apache-2.0) with `/dev/tpmrm0` support and `swtpm` automated tests.
- Implement the standalone Linux API adapter (per ADR-1 below) and CLI/SDK examples for encrypting host config files.
- Add Vault dynamic TLS client cert reload (`GetClientCertificate`) and optional AppRole auth.
- **QA Gate:** Automated `swtpm` + `systemd` VM integration tests + full Kubernetes `v1.37+` KMSv2 regression suite.

#### Phase 4 — Ecosystem Extensions (`v2.1+`, future)
- Cloud KMS backends (AWS KMS, Azure Key Vault, GCP KMS) and Delinea integration.
- Helm chart / Kustomize overlays for Static Pod vs. DaemonSet operational profiles.

---

## 7. Architectural Decision Records (ADRs) Requiring Maintainer Confirmation

| ID | Decision | Options | Recommendation |
| :--- | :--- | :--- | :--- |
| **ADR-1** | **Standalone Linux API Surface** | (a) Local gRPC (`kleidi.crypto.v1`) + CLI subcommands; (b) Local HTTP/REST over Unix socket; (c) D-Bus | **(a) Local gRPC + CLI subcommands (`kleidi encrypt`/`decrypt`):** Reuses gRPC stack, supports binary payloads cleanly, and exposes trivial CLI UX for scripts/systemd units. |
| **ADR-2** | **Vault Container Runtime Base** | (a) `gcr.io/distroless/static-debian12:nonroot` (`CGO_ENABLED=0`); (b) `registry.access.redhat.com/ubi9/ubi-micro`; (c) Keep `centos:stream9` | **(a) Distroless nonroot** (or **(b) `ubi9-micro`** if Red Hat UBI provenance is required): Eliminates 628 CentOS Stream 9 RPM scanner findings and cuts image size by ~85%. |
| **ADR-3** | **Vault Cold-Boot Auth Guidance** | (a) Static Pod + mTLS `cert` auth as default; (b) Keep `k8s` auth DaemonSet as secondary option for managed control planes | **(a) Static Pod / `systemd` + `cert` auth** as primary recommendation for self-hosted control planes; retain `k8s` auth for managed/external control-plane setups. |
| **ADR-4** | **PKCS#11 Multi-Key Rotation** | (a) Config-driven active + legacy `keyLabels` list (`keyID` = label or `label_version`); (b) Two side-by-side Kleidi sockets in `EncryptionConfiguration` | **(a) Config-driven active + legacy `keyLabels`:** Enables single-instance zero-downtime rotation via `EncryptionConfiguration` automatic reload / KMSv2 `Status.KeyId`. |
| **ADR-5** | **TPM 2.0 Go Library** | (a) `github.com/google/go-tpm` (Apache-2.0); (b) `github.com/canonical/go-tpm2` (LGPL/MPL) | **(a) `github.com/google/go-tpm`:** Matches repository Apache-2.0 license policy cleanly. |
| **ADR-6** | **Vault `Status()` Probe Strategy** | (a) Background key/token loop + cached status (optional periodic crypto self-test); (b) Live `GetTransitKey` on every `Status()` call | **(a) Background watcher + lightweight `GetTransitKey`:** Satisfies KMSv2 low-load requirement while detecting sealed/unreachable Vault within one poll interval. |
