# Kleidi Deployment Strategy Analysis

> **Baseline:** Commit `58b279c` (Go `1.27.5`, `k8s.io/kms` `v0.37.4`, `github.com/eclipse-keypont/crypto11` `v1.6.8`, `github.com/hashicorp/vault/api` `v1.23.0`, `go.uber.org/zap` `v1.28.0`).  
> For the full KMSv2 specification audit, prioritized codebase gaps, and v2 architecture/implementation plan, see [kleidiv2.md](kleidiv2.md).

## The Problem: Circular Dependency

The `kube-apiserver` contacts Kleidi over a Unix domain socket (`/tmp/kleidi/kleidi-kms-plugin.socket`) to decrypt secrets in `etcd` **before it can serve any API requests**. A DaemonSet-deployed Kleidi requires the apiserver, scheduler, and controller-manager to be functional in order to be scheduled — creating a deadlock on cold boot or cluster recovery.

```mermaid
graph LR
    A[kube-apiserver] -->|needs socket| B[Kleidi KMS]
    B -->|needs scheduling| C[DaemonSet Controller]
    C -->|needs API| A
    style A fill:#d32f2f,color:#fff
    style B fill:#1565c0,color:#fff
    style C fill:#e65100,color:#fff
```

### Evidence in the Codebase

| File | Dependency |
|------|-----------|
| [cmd/kleidi/main.go](cmd/kleidi/main.go#L27) | Binds `unix:///tmp/kleidi/kleidi-kms-plugin.socket` — the apiserver polls this |
| [configuration/k8s/kind/kind-vault.yaml](configuration/k8s/kind/kind-vault.yaml#L35-L37) | apiserver mounts `/tmp/kleidi` as `extraVolume` — confirms shared host-path socket |
| [configuration/k8s/deploy/dset-kleidi-kms.yaml](configuration/k8s/deploy/dset-kleidi-kms.yaml#L19-L20) | `priorityClassName: system-cluster-critical` + `hostNetwork: true` — mitigations that do **not** break the cycle |
| [configuration/k8s/deploy/vault-sa.yaml](configuration/k8s/deploy/vault-sa.yaml) | `ServiceAccount` + `ClusterRoleBinding` for Vault k8s auth — **requires a live apiserver** |
| [internal/providers/hauthprovider.go](internal/providers/hauthprovider.go#L10-L14) | `getK8sAuth()` → `k8sauth.NewKubernetesAuth()` — projected SA token is unavailable at cold boot |

> [!IMPORTANT]
> The SoftHSM provider already has a working Static Pod path: [configuration/k8s/kind/kind-softhsm.yaml](configuration/k8s/kind/kind-softhsm.yaml#L12-L15) mounts `softhsm-pod-kleidi-kms.yaml` directly into `/etc/kubernetes/manifests/`. The circular dependency problem is most acute with the **Vault provider using Kubernetes auth**.

---

## Current Repository Baseline & Recent QA Findings (`58b279c`)

Since the initial analysis, the dependency stack and QA coverage have advanced:

- **Modernized KMSv2 & Dependency Stack:** Upgraded to Go `1.27.5`, `k8s.io/kms` `v0.37.4` (pure `google.golang.org/protobuf`; deprecated `gogo/protobuf` removed), `github.com/eclipse-keypont/crypto11` `v1.6.8` (Eclipse Foundation successor to `ThalesIgnite/crypto11`), `github.com/hashicorp/vault/api` `v1.23.0` (`auth/kubernetes` `v0.12.0`, `auth/cert`), and `go.uber.org/zap` `v1.28.0`. All Go modules and compiled binaries scan with **0 CVEs** in Grype (`grype dir:.`).
- **Kubernetes `1.32–1.37` Ecosystem Context:** KMSv2 (`KEP-3299` / `KMSv2KDF`) is GA and the sole supported API; the Storage Version Migrator (`KEP-4192`) moved in-tree into `kube-controller-manager`, streamlining bulk re-encryption after KEK rotation.
- **Verified Both Auth Modes E2E:** Both HashiCorp Vault `k8s` auth (with `audience=vault` `TokenReview`) and mTLS `cert` auth ([configuration/kleidi/cert-auth/](configuration/kleidi/cert-auth/)) — as well as SoftHSMv2 PKCS#11 and Vault transit key rotation — passed end-to-end QA against Kubernetes `v1.37.0` + `etcd` `3.7.0` and Vault `2.2.2`.
- **`kind` vs. Systemd-Free QA:** Under rootless Podman on hosts with default `fs.inotify.max_user_instances=128`, `kindest/node` fails to boot `systemd` (`Too many open files`). Running `etcd` + `kube-apiserver` containers directly in Podman provides a reliable systemd-free CI/QA path for Kubernetes KMSv2 testing, while VM/bare-metal environments remain necessary for `systemd` and hardware TPM testing.
- **Container Base Image Trade-Offs:** The runtime base `quay.io/centos/centos:stream9` carries ~201–289 MB total footprint, runs as `root`, and triggers Grype false-positive/scanner noise due to CentOS `.el9` vs. RHEL `.el9_x` RPM version comparisons (`CVE-2026-13757` on `p11-kit-0.26.4-1.el9`). Minimal non-root images (`distroless`/`ubi9-micro` for Vault with `CGO_ENABLED=0`; `ubi9-minimal` for HSM) or native Linux packages address this cleanly.

---

## Strategic Context: Standalone Linux Roadmap

Kleidi is planned to evolve beyond Kubernetes KMSv2 into a **general-purpose Linux configuration encryption daemon**, supporting:

- **KMS backends** — HashiCorp Vault (Transit)
- **HSM backends** — SoftHSM / PKCS#11 hardware
- **TPM backends** — TPM 2.0 chips (currently a [stub](internal/providers/tpm2.go#L7-L9) in the codebase)

This roadmap makes the deployment model decision strategic, not just tactical. A solution that also serves standalone Linux gets double value.

### What the current code already supports for systemd

| Code Element | systemd Readiness |
|---|---|
| [cmd/kleidi/main.go](cmd/kleidi/main.go) | ✅ Pure Go binary with CLI flags (`-listen`, `-provider`, `-configfile`, `-debugmode`) — maps directly to `ExecStart` |
| [withShutdownSignal()](internal/utils/startprovider.go#L109-L121) | ✅ Handles `SIGTERM`, `SIGINT`, `os.Interrupt` — exactly what `systemctl stop` sends |
| [internal/utils/validatevar.go](internal/utils/validatevar.go#L14-L16) | ⚠️ Enforces `unix://` scheme — fine for socket-based IPC, but standalone consumers may need a different API surface |
| [internal/utils/startprovider.go](internal/utils/startprovider.go#L21-L31) | ⚠️ All providers hard-wired to `service.NewGRPCService()` (Kubernetes KMSv2 gRPC) — standalone mode may need an alternative service wrapper |
| [internal/providers/tpm2.go](internal/providers/tpm2.go) | ⚠️ Placeholder only (`log.Fatalln`). TPM access (`/dev/tpm0`, `/dev/tpmrm0`) is fundamentally a host concern — awkward inside containers |
| [getCertAuth()](internal/providers/hauthprovider.go#L16-L20) | ✅ TLS cert auth for Vault — works without Kubernetes, no apiserver dependency |
| [configuration/kleidi/softhsm-config.json](configuration/kleidi/softhsm-config.json) | ⚠️ References `/usr/lib64/softhsm/libsofthsm.so` — this library is inside the container image today; must be a host package for systemd |

---

## Option A — Static Pod

A Pod manifest placed in `/etc/kubernetes/manifests/` is run by the local `kubelet` with **no scheduler, controller-manager, or apiserver involvement**. The kubelet launches it alongside the other control-plane static pods.

### Pros

| # | Advantage |
|---|-----------|
| 1 | **Breaks the circular dependency** — kubelet-managed, starts in parallel with the apiserver |
| 2 | **Near-zero effort** — SoftHSM already works this way; Vault needs only a new static manifest and switching to `cert` auth (already implemented and QA-verified) |
| 3 | **Reuses everything** — existing container images, volume paths, config JSON, and init container logic |
| 4 | **Mirror pod observability** — `kubectl logs` and metrics work once the apiserver comes up |
| 5 | **Init container compatible** — the SoftHSM init logic (token initialization, `softhsm2-util`, `pkcs11-tool`) runs unchanged |

### Cons

| # | Disadvantage |
|---|-------------|
| 1 | **Vault `k8s` auth still fails at cold boot** — projected SA tokens require a live apiserver. Must switch to `cert` auth (`getCertAuth()` exists, and mTLS certs must be provisioned on control-plane nodes) |
| 2 | **Out-of-band delivery** — cannot `kubectl apply`; manifests must be placed on disk via infrastructure-as-code (Ansible, cloud-init, Terraform provisioner) |
| 3 | **Node-by-node updates** — image version changes require overwriting the file on every control-plane node |
| 4 | **No value for standalone Linux roadmap** — this is purely a Kubernetes deployment model; zero reuse for the non-K8s use case |
| 5 | **No value for TPM work** — TPM access inside a container requires device passthrough, securityContext escalation, and often breaks with container runtime isolation |

---

## Option B — Linux Package + `systemd`

The `kleidi` binary is packaged as a `.deb`/`.rpm`, installed on each node, and managed by `systemd`. It starts at OS boot, before any Kubernetes component.

### Pros

| # | Advantage |
|---|-----------|
| 1 | **Complete independence from Kubernetes** — no kubelet, no container runtime, no scheduler needed |
| 2 | **Deterministic boot ordering** — `After=network.target`, `Before=kubelet.service` via native systemd directives |
| 3 | **Directly enables the standalone Linux roadmap** — the same binary, package, and unit file serve both Kubernetes and non-Kubernetes deployments |
| 4 | **Natural fit for TPM** — host-native access to `/dev/tpm0` and `/dev/tpmrm0` without container device passthrough complexity |
| 5 | **`cert` auth eliminates all K8s dependencies** — `getCertAuth()` already exists; TLS certs on disk is the standard pattern for host daemons |
| 6 | **Signal handling already works** — `withShutdownSignal()` handles `SIGTERM`/`SIGINT`, which is exactly what `systemctl stop` sends |
| 7 | **Single artifact, multiple deployment modes** — one Go binary serves K8s control-plane nodes and standalone Linux hosts |
| 8 | **Air-gapped / immutable OS friendly** — no container image pull at boot; the binary is on-disk |

### Cons

| # | Disadvantage |
|---|-------------|
| 1 | **OS packaging matrix** — must maintain `.deb` (Debian/Ubuntu), `.rpm` (RHEL/Fedora/SUSE), and potentially tarballs for immutable distributions (Flatcar, Bottlerocket) |
| 2 | **SoftHSM init refactoring** — the init container shell script (token setup, `softhsm2-util`, `pkcs11-tool`) must become an `ExecStartPre` script or a separate oneshot unit |
| 3 | **Host library dependency for SoftHSM** — `libsofthsm2` must be a declared package dependency instead of being baked into the container image |
| 4 | **Credential provisioning without Kubernetes** — TLS certs, Vault tokens, or AppRole secrets must be pre-placed on disk during node provisioning, with a rotation strategy outside Kubernetes |
| 5 | **New CI/CD pipeline** — the existing [prdContainerBuild.sh](prdContainerBuild.sh) and [devContainerBuild.sh](devContainerBuild.sh) produce OCI images only; a parallel pipeline for `.deb`/`.rpm` must be built |
| 6 | **Testing infrastructure gap** — `kind` (and systemd-free container QA) cannot exercise `systemd` lifecycle or hardware TPM; a VM-based (`swtpm`) or bare-metal test environment is needed — though this is **required anyway** for TPM development |

---

## Side-by-Side Comparison

| Dimension | DaemonSet / Regular Pod (current) | Static Pod | Linux + systemd |
|-----------|:---------------------------------:|:----------:|:---------------:|
| Breaks circular dependency | ✗ | ✓ | ✓ |
| Depends on kubelet | ✓ | ✓ | ✗ |
| Depends on container runtime | ✓ | ✓ | ✗ |
| Vault `k8s` auth works at cold boot | ✗ | ✗ | N/A (use `cert`) |
| SoftHSM init container reuse | ✓ | ✓ | ✗ (rewrite as `ExecStartPre`) |
| Enables standalone Linux use case | ✗ | ✗ | ✓ |
| Enables TPM provider naturally | ✗ | ✗ | ✓ |
| `kubectl logs` observability | ✓ | ✓ (mirror pod) | ✗ (`journalctl -u kleidi`) |
| Deployment via `kubectl apply` | ✓ | ✗ | ✗ |
| Image/binary update mechanism | Rolling update | File overwrite per node | `apt upgrade` / `dnf update` |
| Effort to implement | — | **Low** | **Medium-High** |
| Strategic value for roadmap | None | Low | **High** |

---

## Gap Summary vs. Current Repository & KMSv2 Spec

A full audit of the codebase against the Kubernetes KMSv2 specification (`k8s.io/kms` `v0.37.4` / KEP-3299) surfaced key gaps to address in **Kleidi v2** (detailed in [kleidiv2.md](kleidiv2.md)):

1. **Concurrency & Crash-Safety (`hvault.go`):** `LatestKeyID` is read and written concurrently by `Status()` and `Encrypt()` without synchronization; provider paths call `zap.L().Fatal` (`os.Exit(1)`) instead of returning degraded `Status` or errors.
2. **KMSv2 Protocol Strictness:** `hvaultRemoteService.Decrypt()` does not validate `req.KeyID`; `Status()` performs 4–5 Vault HTTP calls (including an `encrypt`+`decrypt` probe) on every poll instead of lightweight status reporting; `pkcs11RemoteService.Status()` returns a hardcoded `"ok"` without checking HSM availability and supports only a single key (blocking PKCS#11 rotation).
3. **Socket & Static Security:** Unix domain socket permissions rely on default umask instead of explicit `0600`/`0660`; `results.sarif` still carries two unresolved `gosec` findings (`G407` in `pkcs11.go`, `G304` in `hvault.go`).
4. **Deployment & Manifest Alignment:** [configuration/k8s/deploy/vault-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-pod-kleidi-kms.yaml) is still a `Pod` (not a Static Pod for `/etc/kubernetes/manifests/`), still references `:vault-dev` and `k8s` auth, and [configuration/k8s/kind/kind-vault.yaml](configuration/k8s/kind/kind-vault.yaml) does not mount a Vault Static Pod manifest.
5. **Architecture, Observability & CI/CD:** `startprovider.go` hard-wires providers to `service.NewGRPCService()`, duplicates startup boilerplate, ignores `debug` in `startSofthsm`/`startHvault`, lacks `uid` logging in `pkcs11.go` / Prometheus metrics / OpenTelemetry trace propagation, and `.github/` has no CI workflows yet.

---

## Level of Effort: Linux + `systemd` Refactoring

### Phase 1 — Immediate Kubernetes Fix (~2–3 days, Low)

Unblock the circular dependency now with Static Pods while the `systemd` and v2 code foundation are built.

| Task | Detail | Effort |
|------|--------|--------|
| Vault static pod manifest | Adapt [vault-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-pod-kleidi-kms.yaml) for `/etc/kubernetes/manifests/`; remove `serviceAccount` and projected token volume; switch to `cert` auth with `:vault-latest` | **Low** |
| Vault config for cert auth | Reference [vault-config-cert.json](configuration/kleidi/cert-auth/vault-config-cert.json) (`"authmethod": "cert"`); mount host TLS certs via `VAULT_CACERT` / `VAULT_CLIENT_CERT` / `VAULT_CLIENT_KEY` | **Low** |
| Update `kind-vault.yaml` | Add `extraMounts` for `/etc/kubernetes/manifests/kleidi-kms.yaml` and TLS certs like [kind-softhsm.yaml](configuration/k8s/kind/kind-softhsm.yaml) already does | **Low** |

---

### Phase 2 — `systemd` Foundation (~2–3 weeks, Medium)

Core infrastructure shared between Kubernetes and standalone Linux. This is the investment that pays off in both worlds.

| Task | Detail | Effort |
|------|--------|--------|
| `kleidi.service` unit file | `ExecStart=/usr/bin/kleidi -provider=... -configfile=/etc/kleidi/config.json -listen=unix:///run/kleidi/kleidi.socket`; `Restart=on-failure`; `After=network.target`; optional `Before=kubelet.service` for K8s nodes | **Low** |
| SoftHSM init as `ExecStartPre` | Port the init container [shell logic](configuration/k8s/deploy/dset-kleidi-kms.yaml#L26-L48) to `/usr/lib/kleidi/init-softhsm.sh`; run as `ExecStartPre=-/usr/lib/kleidi/init-softhsm.sh` | **Medium** |
| Binary packaging | Add `goreleaser` or `nfpm` config to produce `.deb` and `.rpm` from [cmd/kleidi/main.go](cmd/kleidi/main.go). Note: SoftHSM uses CGO while Vault can be pure Go (`CGO_ENABLED=0`) | **Medium** |
| CI/CD pipeline extension | Add GitHub Actions workflows in `.github/workflows/` to run `go vet`, `go test -race`, `gosec`, `grype`, multi-arch OCI images, and `.deb`/`.rpm` packages | **Medium** |
| Credential provisioning documentation | Document TLS cert placement (`/etc/kleidi/tls/`) and rotation for Vault `cert` auth on host nodes (expanding [docs/vault.md](docs/vault.md)) | **Low** |
| Deployment automation | Ansible role or cloud-init template: install package → place config → place TLS certs → `systemctl enable --now kleidi` | **Medium** |

---

### Phase 3 — Standalone Linux Mode (~6–10 weeks, High — new feature work)

This is the roadmap work: Kleidi as a general-purpose config encryption daemon beyond Kubernetes (expanded in [kleidiv2.md](kleidiv2.md)).

| Task | Detail | Effort |
|------|--------|--------|
| TPM2 provider implementation | Complete [internal/providers/tpm2.go](internal/providers/tpm2.go) stubs using `github.com/google/go-tpm` (Apache-2.0) and host-native `/dev/tpmrm0` access | **High** |
| API surface decision | The current interface is Kubernetes KMSv2 gRPC (`service.NewGRPCService` in [startprovider.go](internal/utils/startprovider.go#L41-L45)). Standalone Linux consumers will not speak KMSv2. Decide: local REST API, CLI subcommand, D-Bus, or a generic gRPC service? | **High** |
| Provider abstraction refactor | [startprovider.go](internal/utils/startprovider.go#L21-L31) hardwires all providers to `service.NewGRPCService()`; standalone mode needs a clean `core.Provider` interface with pluggable transport adapters | **Medium-High** |
| Socket path flexibility | [validatevar.go](internal/utils/validatevar.go#L14-L16) enforces `unix://` scheme only — may need configurable socket permissions (`0600`/`0660`), `sd_notify`, or alternative listeners for standalone use | **Low-Medium** |
| VM/bare-metal test environment | `kind` / container QA cannot exercise `systemd` lifecycle or hardware TPM; add QEMU/libvirt + `swtpm` CI alongside systemd-free `kube-apiserver`+`etcd` QA | **High** |
| OS packaging matrix expansion | Add Flatcar/Bottlerocket tarball builds, ARM64 cross-compilation | **Medium** |

---

### LOE Summary

```
Phase 1 — Static Pod (immediate K8s fix):               LOW     (~2–3 days)
Phase 2 — systemd foundation (shared infrastructure):   MEDIUM  (~2–3 weeks)
Phase 3 — Standalone Linux mode (new features):         HIGH    (~6–10 weeks)
```

---

## Recommendation

> [!IMPORTANT]
> With the standalone Linux roadmap confirmed, the `systemd` path transitions from "expensive detour" to **foundational investment**. It is the only option that serves both the Kubernetes circular dependency fix and the planned non-Kubernetes use case. The recommended approach is a **phased dual-track**, executed alongside the KMSv2 hardening in [kleidiv2.md](kleidiv2.md).

### Track 1 — Immediate (this sprint)
Deploy **Static Pods** for both SoftHSM and Vault to eliminate the circular dependency now. SoftHSM already works this way. Vault requires switching to `cert` auth — the code (`getCertAuth()` in [hauthprovider.go](internal/providers/hauthprovider.go#L16-L20)) is already implemented and E2E-verified; only the static manifest and TLS cert provisioning workflow are needed.

### Track 2 — Near-term (next milestone)
Fix the P0/P1 KMSv2 concurrency, crash-safety, and container-hardening gaps identified in [kleidiv2.md](kleidiv2.md), and build the **systemd foundation** (Phase 2): unit file, binary packaging, SoftHSM init port, CI/CD, and deployment automation.

### Track 3 — Feature milestone
Implement **standalone Linux mode** (Phase 3): complete the TPM2 provider, design the non-KMSv2 API surface, and build the VM/`swtpm` test infrastructure.

> [!WARNING]
> The **most consequential architectural decision** ahead is the API surface for standalone Linux mode. Today, [startprovider.go](internal/utils/startprovider.go#L41-L45) binds every provider to `service.NewGRPCService()` — the Kubernetes KMSv2 gRPC protocol. Non-Kubernetes consumers will not speak this protocol. This decision (local REST, CLI, D-Bus, generic gRPC) should be finalized via ADR in [kleidiv2.md](kleidiv2.md) **before** Phase 3 begins, as it shapes the refactoring scope in `startprovider.go`, `validatevar.go`, and `main.go`.
