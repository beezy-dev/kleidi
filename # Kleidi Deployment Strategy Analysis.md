# Kleidi Deployment Strategy Analysis

> **Baseline:** `v1.3.0` (`f10d7ef`) -> **Kleidi `v2.0` (`dev/v2` Phases 1–4 Implemented)** (`github.com/beezy-dev/kleidi/v2`, Go `1.27.5`, `k8s.io/kms` `v0.37.4`, `github.com/google/go-tpm` `v0.9.8`, `github.com/eclipse-keypont/crypto11` `v1.6.8`, `github.com/hashicorp/vault/api` `v1.23.0`).  
> Historical deployment-model comparison preserved below; for the completed `v2.0` architecture and `dev/v2` delivery record, see [kleidiv2.md](kleidiv2.md).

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

## Current Repository Baseline & Recent QA Findings (`v1.3.0` / `f10d7ef`)

Since the initial analysis, `v1.3.0` (`f10d7ef`, QA report [qa-0682827.md](docs/qa/qa-0682827.md)) shipped dependency modernization and non-breaking hardening, and `v2.0` Phases 1–4 have now implemented unified `core.Provider` resilience, pure-Go TPM 2.0 (`internal/providers/tpm2`), `systemd` + `.deb`/`.rpm` + distroless containers, and standalone Linux mode (`kleidi.crypto.v1`):

- **Modernized KMSv2, Zero Go CVEs & Zero `gosec` Findings:** Built on Go `1.27.5`, `k8s.io/kms` `v0.37.4` (pure `google.golang.org/protobuf`; `gogo/protobuf` removed), `github.com/eclipse-keypont/crypto11` `v1.6.8`, `github.com/hashicorp/vault/api` `v1.23.0`, and `go.uber.org/zap` `v1.28.0`. Repository and compiled binary scans report **0 CVEs** in Grype (`grype dir:.`) and **0 issues** in `gosec@v2.30.0` (`make gosec`), enforced by [.github/workflows/ci.yml](.github/workflows/ci.yml).
- **Hardened Vault & Static Pod Bootstrap:** Eliminated the `LatestKeyID` data race, synchronized `EncryptResponse.KeyID` on Vault Transit rotation, enforced `Decrypt` `KeyID` validation, fixed token renewal payloads, and added [configuration/k8s/deploy/vault-static-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-static-pod-kleidi-kms.yaml) for cold-boot mTLS `cert`-auth deployments.
- **Kubernetes `1.32–1.37` Ecosystem Context:** KMSv2 (`KEP-3299` / `KMSv2KDF`) is GA and the sole supported API; the Storage Version Migrator (`KEP-4192`) moved in-tree into `kube-controller-manager`, streamlining bulk re-encryption after KEK rotation.
- **Verified Both Auth Modes E2E:** Both HashiCorp Vault `k8s` auth (with `audience=vault` `TokenReview`) and mTLS `cert` auth ([configuration/kleidi/cert-auth/](configuration/kleidi/cert-auth/)) — as well as SoftHSMv2 PKCS#11 and Vault transit key rotation — passed end-to-end QA against Kubernetes `v1.37.0` + `etcd` `3.7.0-0` and Vault `2.2.2`.
- **`kind` vs. Systemd-Free QA:** Under rootless Podman on hosts with default `fs.inotify.max_user_instances=128`, `kindest/node` fails to boot `systemd` (`Too many open files`). Running `etcd` + `kube-apiserver` containers directly in Podman provides a reliable systemd-free CI/QA path for Kubernetes KMSv2 testing, while VM/bare-metal (`swtpm` / `/dev/tpmrm0`) environments remain necessary for `systemd` and TPM 2.0 testing.
- **Container Base Image Trade-Offs:** The runtime base `quay.io/centos/centos:stream9` carries ~201–289 MB total footprint, runs as `root`, and triggers Grype false-positive/scanner noise due to CentOS `.el9` vs. RHEL `.el9_x` RPM version comparisons (`CVE-2026-13757` on `p11-kit-0.26.4-1.el9`). Minimal non-root `CGO_ENABLED=0` images (`distroless`/`ubi9-micro` serving both **TPM 2.0** and **Vault**) or native Linux packages address this cleanly.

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

### Evaluating TPM 2.0 as a Replacement for Vault & SoftHSM

In **Kleidi v2 (`dev/v2`)**, **TPM 2.0 (`github.com/google/go-tpm`, `CGO_ENABLED=0`)** is elevated to a first-class/primary backend and formally evaluated as a replacement for HashiCorp Vault and SoftHSM/PKCS#11 (both of which remain supported in `v2.0`). See [kleidiv2.md §5](kleidiv2.md#5-evaluating-tpm-20-as-a-replacement-for-vault--hsm) for the full matrix and go/no-go criteria.

- **Eliminates Cold-Boot & CGO Trade-Offs Together:** TPM 2.0 avoids Vault's network/apiserver circular dependency at cold boot *and* avoids SoftHSM's `libsofthsm2` CGO/container dependency, compiling into a single static binary for both host `systemd` services and ~25–35 MB distroless containers.
- **Single-Node vs. Multi-Node HA Key Distribution:** Because each physical/virtual TPM has a node-local SRK, single-node Kubernetes and standalone Linux hosts work out-of-the-box, while **HA control planes** require sharing cluster KEK material across nodes via `TPM2_Duplicate`/`TPM2_Import` plus an offline encrypted disaster-recovery escrow backup before replacing Vault or a network HSM.
- **Host-Native Reinforces `systemd`:** Clean, unprivileged access to `/dev/tpmrm0` (via `tss` group permissions) fits native `.deb`/`.rpm` `systemd` deployments without privileged container device passthrough.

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

## Remaining Architectural Gap Summary for Kleidi v2 (`dev/v2`)

With `v1.3.0` having resolved the Vault `LatestKeyID` race, rotation `KeyID` skew, `Decrypt` `KeyID` validation, `gosec` findings, CI pipeline, and Vault `cert`-auth Static Pod manifest, the remaining gaps from the `k8s.io/kms` `v0.37.4` / KEP-3299 audit are scoped for **Kleidi v2** (detailed in [kleidiv2.md](kleidiv2.md)):

1. **Provider Crash-Safety (`hvault.go`):** Provider paths still call `zap.L().Fatal` (`os.Exit(1)`) instead of returning degraded `Status` (`healthz: "nok"`) and typed errors with background re-authentication.
2. **KMSv2 Probe Load & PKCS#11 Rotation:** Vault `Status()` still executes 4–5 HTTP calls per poll instead of background watching; `pkcs11RemoteService.Status()` returns a hardcoded `"ok"` without probing HSM availability and supports only a single key label.
3. **Socket Hardening:** Unix domain socket permissions rely on default umask instead of explicit `0600`/`0660`.
4. **Architecture, Observability & TPM 2.0:** `startprovider.go` hard-wires providers to `service.NewGRPCService()`, duplicates startup boilerplate, leaves `debug` unused in `startSofthsm`/`startHvault`, lacks Prometheus metrics / OpenTelemetry trace propagation, and [internal/providers/tpm2.go](internal/providers/tpm2.go) remains a placeholder stub.

---

## Level of Effort: `v2` & TPM 2.0 + `systemd` Roadmap

### Phase 1 — Static Pod Cold-Boot Fix (**Completed in `v1.3.0`**)

The Vault `cert`-auth cold-boot workaround is shipped in `v1.3.0` via [vault-static-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-static-pod-kleidi-kms.yaml) and documented in [docs/vault.md](docs/vault.md#L660-L663); optional `kind` local-dev overlay updates remain non-blocking.

---

### Track 2 (near-term, `dev/v2` Phases 1–2) — Core Provider Refactor & TPM 2.0 First-Class Backend (~4–6 weeks)

Elevate TPM 2.0 ahead of standalone Linux API work so the core runtime and Vault/HSM replacement evaluation happen first.

| Task | Detail | Effort |
|------|--------|--------|
| `core.Provider` & KMSv2 resilience (Phase 1) | Refactor [startprovider.go](internal/utils/startprovider.go) around `core.Provider`, socket `0600`/`0660` permissions, non-fatal `hvault` + `LifetimeWatcher`, `pkcs11` health/close/multi-key rotation, Prometheus + OTel | **Medium** |
| TPM 2.0 primary provider (Phase 2) | Complete [internal/providers/tpm2.go](internal/providers/tpm2.go) with `github.com/google/go-tpm` (`CGO_ENABLED=0`), `/dev/tpmrm0`, SRK + sealed versioned KEKs, non-brittle default PCR policy, and rotation | **High** |
| HA key distribution & DR escrow (Phase 2) | Implement `TPM2_Duplicate`/`TPM2_Import` cluster KEK bootstrap + encrypted offline escrow (`kleidi tpm`) and run Vault/HSM replacement benchmarks + evaluation | **High** |
| `swtpm` + K8s KMSv2 E2E CI (Phase 2) | Automated single-node and 3-node simulated HA `swtpm` + `etcd`/`kube-apiserver` CI verification | **Medium-High** |

---

### Track 3 (`dev/v2` Phases 3–4) — `systemd` Foundation, Hardened Containers & Standalone Linux (~4–5 weeks)

| Task | Detail | Effort |
|------|--------|--------|
| `kleidi.service` & OS packaging (Phase 3) | `systemd` unit (`/dev/tpmrm0` / `tss` access, `sd_notify`), `ExecStartPre` SoftHSM init port, `.deb`/`.rpm`/tarball packaging (`goreleaser`/`nfpm`), VM/`swtpm` `systemd` CI | **Medium** |
| Minimal non-root containers (Phase 3) | Single `CGO_ENABLED=0` distroless / `ubi9-micro` image serving both **TPM 2.0** and **Vault**, non-root HSM image, multi-arch (`amd64`/`arm64`), SBOM & Cosign | **Medium** |
| Standalone Linux mode & `v2.0 GA` (Phase 4) | Standalone Linux API surface (ADR-1: local gRPC + `kleidi encrypt`/`decrypt`), Vault dynamic cert reload + AppRole, Go module bump to `/v2` | **Medium-High** |

---

### LOE Summary (`dev/v2`)

```
Track 1 (v1.3.0 Vault Static Pod + hardening):               DONE
Track 2 (dev/v2 Phases 1–2: Core refactor + TPM 2.0 primary): ~4–6 weeks
Track 3 (dev/v2 Phases 3–4: systemd, containers, standalone): ~4–5 weeks
```

---

## Recommendation

> [!IMPORTANT]
> **TPM 2.0 + `systemd` converges Kubernetes and standalone Linux into one zero-dependency host runtime.** Elevating TPM 2.0 ahead of the standalone Linux API adapter lets Kleidi validate whether TPM 2.0 can replace SoftHSM and self-hosted Vault early in `v2.0-beta`, while keeping `hvault` and `pkcs11` supported for centralized policy and network HSM users.

1. **Completed (`v1.3.0`):** Vault mTLS Static Pod support ([vault-static-pod-kleidi-kms.yaml](configuration/k8s/deploy/vault-static-pod-kleidi-kms.yaml)), concurrency/rotation hardening, `gosec`, and CI.
2. **Next (`dev/v2` Phases 1–2):** Land the `core.Provider` refactor (`Phase 1`), then implement the **TPM 2.0 first-class provider** (`github.com/google/go-tpm`), HA `TPM2_Duplicate`/`TPM2_Import` + DR escrow tooling, and execute the Vault/HSM replacement benchmark and evaluation gate (`Phase 2`).
3. **Follow-on (`dev/v2` Phases 3–4):** Deliver the `systemd` unit + `.deb`/`.rpm` + hardened non-root containers (`Phase 3`), finalize ADR-1 (`kleidi.crypto.v1` + CLI subcommands) for standalone Linux, and tag `v2.0.0` (`Phase 4`).
