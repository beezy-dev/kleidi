# TPM 2.0 Vault & HSM Replacement Evaluation Report (`v2.0` Pre-GA)

> **Plan Reference:** [kleidiv2.md §5.4](../kleidiv2.md#54-evaluation--migration-strategy-v20-keeps-vault--pkcs11)  
> **Scope:** Evaluates whether Kleidi's pure-Go `tpm2` backend (`github.com/google/go-tpm`, `CGO_ENABLED=0`) satisfies all architectural, performance, HA, disaster-recovery, and operational criteria to replace **SoftHSM / PKCS#11** and self-hosted **HashiCorp Vault Transit**.

---

## 1. Evaluation Gate Summary (Section 5.4 Criteria)

| Criterion | Verification Method | Result | Notes |
| --- | --- | --- | --- |
| **1. Single-Node & 3-Node Simulated HA + Rotation** | `TestTPM2ServiceLifecycleEncryptDecrypt`, `TestTPM2KeyRotation`, `TestTPM2ThreeNodeHAClusterDuplicateImport`, `scripts/qa/run-e2e-qa.sh`, [`scripts/qa/run-vm-resilience-qa.sh`](../scripts/qa/run-vm-resilience-qa.sh) | **PASS** | 3 independent `swtpm` TPMs verified `TPM2_Duplicate`/`TPM2_Import` KEK distribution, cross-node encrypt/decrypt, and `v1` → `v2` rotation under `go test -race` and real `kube-apiserver` `v1.37.0` + `etcd` `3.7.0-0`. Live concurrent rotation (`RES-08`), socket watchdog (`RES-02`), and `SIGKILL` recovery (`RES-04`) also passed against kernel `/dev/tpmrm0` on Ubuntu 26.10 and Fedora 45 (`11/11 PASS` each). |
| **2. Latency & Throughput Benchmarks** | `go test -run '^$' -bench=BenchmarkTPM2`, 20× `kmsclient -mode=full` on `/dev/tpmrm0` | **PASS** | Sealed AES-256-GCM KEK architecture yields `752.2 ns/op` (`Encrypt`), `316.6 ns/op` (`Decrypt`), and `65.6 µs/op` (`Status`) on `swtpm`. Real kernel `tpm_tis` `/dev/tpmrm0` VM full-cycle KMSv2 runs (`Status` + `Encrypt` + `Decrypt`) measured `30.78 ms` avg on Ubuntu 26.10 and `30.68 ms` avg on Fedora 45. |
| **3. Node-Loss & Disaster Recovery Escrow Drill** | `TestTPM2DisasterRecoveryEscrow`, [`resilience-dr-test-matrix.md`](resilience-dr-test-matrix.md) (`RES-05`–`RES-07`, `RES-09`, `RES-11`) | **PASS** | PBKDF2-SHA256 (`600,000` iterations) + AES-256-GCM escrow verified offline across fresh replacement TPM (`swtpm`) and on live `/dev/tpmrm0` VMs: wrong passphrase, 1-byte tamper, malformed JSON rejected (`RES-06`); wrong `KLEIDI_TPM_AUTH` failed fast without SRK/key clobbering (`RES-07`); `.deb`/`.rpm` upgrade/removal & full VM reboot preserved secrets (`RES-09`, `RES-11`). |
| **4. OS Upgrade Safety vs. PCR Binding** | `TestTPM2PCRPolicyBindingAndDefaultSafety`, `RES-10`, `RES-11` | **PASS** | Default policy (`pcrPolicy.enabled: false`, ADR-8) survives `TPM2_PCRExtend` on PCR 7 and full VM reboots (`RES-11`); opt-in `pcrPolicy.enabled: true` (`pcrs: [7]`) enforces PCR matching and blocks `Unseal` on PCR drift. AppArmor (`0` denials) & SELinux `Enforcing` (`0` AVC denials) verified (`RES-10`). |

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

**Physical Hardware Note:** On discrete/firmware silicon TPM 2.0 chips over LPC/SPI (`/dev/tpmrm0`), `TPM2_GetCapability`, `TPM2_Create`, `TPM2_Load`, and `TPM2_Unseal` typically execute in **10–40 ms** per TPM command. Because Kleidi unseals KEKs into AES-256-GCM instances at startup/rotation and only runs `TPM2_GetCapability` during `Status()` polls (every 60s healthy / 10s unhealthy in Kubernetes), physical TPM latency does not bottleneck `Encrypt`/`Decrypt` calls or `kube-apiserver` `KMSv2KDF` traffic. Direct physical silicon latency & handle safety (`HW-01`–`HW-03`) can be benchmarked without rebooting via [`scripts/qa/run-hw-tpm-qa.sh`](../scripts/qa/run-hw-tpm-qa.sh).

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
| Physical Silicon TPM 2.0 (Handle Safety, Benchmarks, PCR 16 Drift) | `HW-01` – `HW-03` | Ready (Zero-Reboot) | Run `sudo ./scripts/qa/run-hw-tpm-qa.sh` on a physical TPM 2.0 host (`/dev/tpmrm0`). |
| Physical OS / Kernel Upgrade + Reboot Persistence | `HW-04` | Pending | Validate on dedicated test hardware during kernel upgrade + reboot cycle (including optional UEFI Secure Boot PCR 7 testing). |
