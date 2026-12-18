# TPM 2.0 Vault & HSM Replacement Evaluation Report (`v2.0` Pre-GA)

> **Plan Reference:** [kleidiv2.md §5.4](../kleidiv2.md#54-evaluation--migration-strategy-v20-keeps-vault--pkcs11)  
> **Scope:** Evaluates whether Kleidi's pure-Go `tpm2` backend (`github.com/google/go-tpm`, `CGO_ENABLED=0`) satisfies all architectural, performance, HA, disaster-recovery, and operational criteria to replace **SoftHSM / PKCS#11** and self-hosted **HashiCorp Vault Transit**.

---

## 1. Evaluation Gate Summary (Section 5.4 Criteria)

| Criterion | Verification Method | Result | Notes |
| --- | --- | --- | --- |
| **1. Single-Node & 3-Node Simulated HA + Rotation** | `TestTPM2ServiceLifecycleEncryptDecrypt`, `TestTPM2KeyRotation`, `TestTPM2ThreeNodeHAClusterDuplicateImport`, `scripts/qa/run-e2e-qa.sh`, [`scripts/qa/run-vm-resilience-qa.sh`](../scripts/qa/run-vm-resilience-qa.sh), [`scripts/qa/run-hw-tpm-qa.sh`](../scripts/qa/run-hw-tpm-qa.sh) | **PASS** | 3 independent `swtpm` TPMs verified `TPM2_Duplicate`/`TPM2_Import` KEK distribution, cross-node encrypt/decrypt, and `v1` → `v2` rotation under `go test -race` and real `kube-apiserver` `v1.37.0` + `etcd` `3.7.0-0`. Live concurrent rotation (`RES-08`), socket watchdog (`RES-02`), and `SIGKILL` recovery (`RES-04`) passed against kernel `/dev/tpmrm0` on Ubuntu 26.10 & Fedora 45 (`11/11 PASS` each). On discrete physical `STM ST33KTPM2XSPI` silicon (`HW-01`, [`qa-hw-tpm-biggy-4c112aa.md`](qa/qa-hw-tpm-biggy-4c112aa.md)), custom persistent SRK `0x81000081` lifecycle + `v1` → `v2` rotation passed with all 4 pre-existing host handles (`0x81000001`, `0x81010001`, `0x81800000`, `0x81800001`) untouched and identical post-test. |
| **2. Latency & Throughput Benchmarks** | `go test -run '^$' -bench=BenchmarkTPM2`, 20× `kmsclient -mode=full` on `/dev/tpmrm0` VMs, `HW-02` on discrete silicon | **PASS** | `swtpm` microbenchmarks: `752.2 ns/op` (`Encrypt`), `316.6 ns/op` (`Decrypt`), `65.6 µs/op` (`Status`). VM kernel `/dev/tpmrm0` full-cycle KMSv2 runs averaged `30.78 ms` (Ubuntu 26.10) and `30.68 ms` (Fedora 45). Discrete `STM ST33KTPM2XSPI` silicon measured `Status()` p50 `1.40 ms` (max `1.55 ms`), `KMSv2 gRPC Full Cycle` p50 `1.96 ms` (max `3.19 ms`), `Cold Rotate()` p50 `29.97 ms`, and `Cold Startup` (7 sealed KEKs) p50 `1488.31 ms`. |
| **3. Node-Loss & Disaster Recovery Escrow Drill** | `TestTPM2DisasterRecoveryEscrow`, [`resilience-dr-test-matrix.md`](resilience-dr-test-matrix.md) (`RES-05`–`RES-07`, `RES-09`, `RES-11`, `HW-01`, `HW-03`) | **PASS** | PBKDF2-SHA256 (`600,000` iterations) + AES-256-GCM escrow verified offline across fresh replacement TPM (`swtpm`), on live `/dev/tpmrm0` VMs (wrong passphrase, 1-byte tamper, malformed JSON rejected in `RES-06`; wrong `KLEIDI_TPM_AUTH` failed fast without SRK/key clobbering in `RES-07`; `.deb`/`.rpm` upgrade/removal & VM reboot in `RES-09`, `RES-11`), and on physical `STM ST33KTPM2XSPI` silicon in both `HW-01` and post-PCR-drift `HW-03`. |
| **4. OS Upgrade Safety vs. PCR Binding** | `TestTPM2PCRPolicyBindingAndDefaultSafety`, `RES-10`, `RES-11`, `HW-03` | **PASS** | Default policy (`pcrPolicy.enabled: false`, ADR-8) survives `TPM2_PCRExtend` on PCR 7 and full VM reboots (`RES-11`); opt-in `pcrPolicy.enabled: true` (`pcrs: [7]`) enforces PCR matching and blocks `Unseal` on PCR drift. AppArmor (`0` denials) & SELinux `Enforcing` (`0` AVC denials) verified (`RES-10`). On discrete `STM ST33KTPM2XSPI` silicon (`HW-03`), SHA-256 PCR 16 policy matched before extend, `TPM2_PCRExtend` blocked `TPM2_Unseal` in hardware, offline escrow recovered cleanly, and `TPM2_PCRReset` restored PCR 16 to all zeros. |

---

## 2. Observed Benchmark Results

### 2.1 Go Microbenchmarks (`swtpm`, `Intel(R) Core(TM) Ultra 9 185H`)

Command:

```bash
go test -run '^$' -bench=BenchmarkTPM2 -benchmem -benchtime=200ms ./internal/providers/tpm2
```

| Operation | Throughput / Latency | Memory / Allocs | Notes |
| --- | --- | --- | --- |
| `Encrypt` (`BenchmarkTPM2Encrypt-22`) | `752.2 ns/op` | `624 B/op`, `8 allocs/op` | Random nonce + in-memory AES-256-GCM sealed KEK (`kleidi-kms-plugin_v<N>_<ts>` AAD) |
| `Decrypt` (`BenchmarkTPM2Decrypt-22`) | `316.6 ns/op` | `128 B/op`, `3 allocs/op` | Historical + active `KeyID` lookup + AES-256-GCM open |
| `Status` (`BenchmarkTPM2Status-22`) | `65575 ns/op` (~`65.6 µs`) | `7377 B/op`, `88 allocs/op` | Live `TPM2_GetCapability` hardware probe + active AEAD self-test |

### 2.2 Real Kernel `/dev/tpmrm0` VM End-to-End Benchmarks (`kmsclient -mode=full`, 20 iterations)

Executed under `kleidi.service` (`-mode=both`, `systemd` `Type=notify`, unit security score `5.6 MEDIUM` with zero drop-ins) across `RES-01`–`RES-11` full resilience suites:

| Target VM | Kernel / Package | MAC Policy (`RES-10`) | Full-Cycle Latency (`min` / `p50` / `avg` / `max`) | Resilience & Notes |
| --- | --- | --- | --- | --- |
| **Ubuntu 26.10** (`192.168.122.9`) | `7.3.0-15-generic`, `.deb` | AppArmor (`0` denials) | `26.59 ms` / `30.22 ms` / `30.78 ms` / `36.04 ms` | **`11/11 PASS`** ([Ubuntu QA Report](qa/qa-vm-ubuntu-febc52a.md)); `3.8M` RSS; `0x81000001` SRK persisted cleanly on `tpm_tis`. |
| **Fedora 45 Server** (`192.168.122.241`) | `7.3.9-300.fc45.x86_64`, `.rpm` | SELinux `Enforcing` (`0` AVC denials) | `28.54 ms` / `30.05 ms` / `30.68 ms` / `37.23 ms` | **`11/11 PASS`** ([Fedora QA Report](qa/qa-vm-fedora-b9559ad.md)); SRK `0x81000001` coexisted cleanly with pre-existing handles `0x81010001` & `0x81010016`; use `-metrics-addr=127.0.0.1:19090` if Cockpit occupies `:9090`. |

**Physical Hardware Note:** On discrete/firmware silicon TPM 2.0 chips over LPC/SPI (`/dev/tpmrm0`), per-command latencies are now directly verified below (`2.3`). Direct physical silicon latency & handle safety (`HW-01`–`HW-03`) are verified via [`scripts/qa/run-hw-tpm-qa.sh`](../scripts/qa/run-hw-tpm-qa.sh).

### 2.3 Real Discrete Hardware TPM 2.0 Benchmarks (`STM ST33KTPM2XSPI`, `/dev/tpmrm0` on Ubuntu 26.04.1 LTS)

Executed zero-reboot against a discrete SPI STMicroelectronics TPM 2.0 (`Manufacturer: STM`, `Vendor: ST33KTPM2XSPI`, `Firmware: 9.256.0.0`) on host `biggy` (Ubuntu 26.04.1 LTS, kernel `7.3.4-070304-generic`, `linux/amd64`; [Physical Silicon QA Report](qa/qa-hw-tpm-biggy-4c112aa.md)). Pre-existing host persistent handles (`0x81000001, 0x81010001, 0x81800000, 0x81800001`) remained untouched and matched identically post-test (`PCR16` clean = `true`):

| Operation | Samples | Min | p50 | p95 | Avg | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Direct Status()` `[TPM2_GetCapability]` | 100 | `1.14 ms` | `1.40 ms` | `1.42 ms` | `1.34 ms` | `1.55 ms` |
| `Direct Encrypt()` `[AES-256-GCM]` | 100 | `362 ns` | `421 ns` | `3.90 µs` | `741 ns` | `4.89 µs` |
| `Direct Decrypt()` `[AES-256-GCM]` | 100 | `235 ns` | `244 ns` | `341 ns` | `495 ns` | `16.27 µs` |
| `Cold Rotate()` `[TPM2_GetRandom+Create]` | 5 | `29.60 ms` | `29.97 ms` | `31.02 ms` | `30.11 ms` | `31.02 ms` |
| `Cold Startup` `[TPM2_Load+Unseal x7]` | 5 | `1484.17 ms` | `1488.31 ms` | `1492.63 ms` | `1488.23 ms` | `1492.63 ms` |
| `KMSv2 gRPC Full Cycle` (`Status`+`Encrypt`+`Decrypt`) | 20 | `1.73 ms` | `1.96 ms` | `2.59 ms` | `2.08 ms` | `3.19 ms` |

**Observed Silicon Performance & Operational Notes:**
- **Hot-path KMSv2 headroom:** `Status()` (`1.40 ms` p50, `1.55 ms` max) and full KMSv2 Unix-socket `Status` + `Encrypt` + `Decrypt` gRPC cycles (`1.96 ms` p50, `3.19 ms` max) run roughly **1,000× faster than Kubernetes' `3 s` KMSv2 timeout**, while steady-state `Encrypt`/`Decrypt` stay sub-microsecond in memory (`AES-256-GCM`).
- **Key generation & startup unseal scaling:** Live `Cold Rotate()` (`TPM2_GetRandom` + `TPM2_Create`) completes in `29.97 ms` p50 (`31.02 ms` max). `Cold Startup` unsealing 7 historical/active ECC-protected KEKs took `1488.31 ms` p50 (~`212 ms` per `TPM2_Load` + `TPM2_Unseal` on discrete ST33K silicon); operators with large rotation histories should prune retired historical KEK records once `kube-apiserver` storage re-encryption completes so cold daemon startup stays sub-second.

---

## 3. Supply-Chain & Deployment Trade-Offs

- **Pure Go (`CGO_ENABLED=0`) Shipped (Phases 3–4):** PKCS#11 CGO bindings are isolated behind `-tags pkcs11`; the default `kleidi-kms-plugin` binary, ~21 MB distroless image (`Dockerfile.distroless`), native `.deb`/`.rpm`/immutable-OS `.tar.gz` packages, GPG-signed APT/RPM repository metadata, hardened `systemd` unit (`5.6 MEDIUM`), and `v2.0.0` Helm v3 / Kustomize v5 manifests build and ship with zero C toolchains or `libsofthsm2` runtime libraries.
- **Zero Circular Boot Dependency:** `kubelet` or `systemd` launches Kleidi against `/dev/tpmrm0` before the network stack, Vault, or `kube-apiserver` is available.
- **Zero Known CVEs:** `github.com/google/go-tpm v0.9.8` (Apache-2.0) scans with `No vulnerabilities found` in Grype (`grype dir:.` and compiled binary scans).

---

## 4. Operator Decision Matrix: Replacing Vault & SoftHSM

| Deployment Profile | Recommended Backend | Rationale |
| --- | --- | --- |
| **Standalone Linux Hosts & Single-Node / Edge Kubernetes (K3s, MicroShift)** | **Switch to `tpm2`** (replaces SoftHSM & standalone Vault) | Silicon-rooted SRK, `autoInit`, zero external infra/PKI/CGO dependencies, verified across reboots and AppArmor/SELinux Enforcing. |
| **Self-Hosted 3-Node HA Control Planes (with IaC join ceremony)** | **`tpm2` with `TPM2_Duplicate`/`TPM2_Import` + offline DR escrow** (replaces SoftHSM and optionally Vault) | Eliminates Vault cold-boot dependency while keeping identical cluster KEKs across nodes; requires executing `kleidi tpm` join and escrow procedures. |
| **Enterprise / Regulated Clusters Requiring Centralized Audit, Dynamic Leases, or FIPS 140-3 Level 3 HSM** | **Keep `hvault` (mTLS `cert` or `approle` with live cert reload, Helm/Kustomize `v2.0`) or hardware `pkcs11`** | Vault provides centralized ACL policies, dynamic identity audit trails, and centralized Raft HA without per-node join ceremonies; physical HSMs satisfy FIPS Level 3 tamper boundaries. |

**Recommendation for `v2.0` → `v2.1+`:** Promote **`tpm2`** as Kleidi's recommended local hardware backend (`v2.0 GA`), retain **`hvault`** and **`pkcs11`** as supported backends in `v2.0`, and evaluate deprecating **SoftHSM** container init complexity in `v2.1+`.

---

## 5. Remaining Pre-GA Validation Gates

| Scope | Matrix IDs | Status | Next Action |
| --- | --- | --- | --- |
| Single-VM `/dev/tpmrm0` (`.deb` AppArmor & `.rpm` SELinux Enforcing) | `RES-01` – `RES-11` | **PASS** (`11/11` each) | Completed on Ubuntu 26.10 & Fedora 45 Server. |
| Multi-VM Cross-TPM HA & Hardware-Replacement DR | `HA-01` – `HA-04` | Pending | Run cross-node join, rotation sync, anti-downgrade, and escrow recovery between Ubuntu & Fedora VMs. |
| Physical Silicon TPM 2.0 (Handle Safety, Benchmarks, PCR 16 Drift) | `HW-01` – `HW-03` | **PASS** (`3/3`, discrete `STM ST33KTPM2XSPI`) | Completed zero-reboot on Ubuntu 26.04.1 LTS (`/dev/tpmrm0`, [Physical Silicon QA Report](qa/qa-hw-tpm-biggy-4c112aa.md)). |
| Physical OS / Kernel Upgrade + Reboot Persistence | `HW-04` | Pending | Validate on dedicated test hardware during kernel upgrade + reboot cycle (including optional UEFI Secure Boot PCR 7 testing). |
