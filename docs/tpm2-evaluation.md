# TPM 2.0 Vault & HSM Replacement Evaluation Report (`v2.0-beta`)

> **Plan Reference:** [kleidiv2.md §5.4](../kleidiv2.md#54-evaluation--migration-strategy-v20-keeps-vault--pkcs11)  
> **Scope:** Evaluates whether Kleidi's pure-Go `tpm2` backend (`github.com/google/go-tpm`, `CGO_ENABLED=0`) satisfies all architectural, performance, HA, disaster-recovery, and operational criteria to replace **SoftHSM / PKCS#11** and self-hosted **HashiCorp Vault Transit**.

---

## 1. Evaluation Gate Summary (Section 5.4 Criteria)

| Criterion | Verification Method | Result | Notes |
| --- | --- | --- | --- |
| **1. Single-Node & 3-Node Simulated HA + Rotation** | `TestTPM2ServiceLifecycleEncryptDecrypt`, `TestTPM2KeyRotation`, `TestTPM2ThreeNodeHAClusterDuplicateImport`, `scripts/qa/run-e2e-qa.sh` (Phase 6) | **PASS** | 3 independent `swtpm` TPMs verified `TPM2_Duplicate`/`TPM2_Import` KEK distribution, cross-node encrypt/decrypt, and `v1` → `v2` rotation under `go test -race` and real `kube-apiserver` `v1.37.0` + `etcd` `3.7.0-0`. |
| **2. Latency & Throughput Benchmarks** | `go test -run '^$' -bench=BenchmarkTPM2 -benchmem -benchtime=200ms ./internal/providers/tpm2` | **PASS** | Sealed AES-256-GCM KEK architecture yields `752.2 ns/op` (`Encrypt`), `316.6 ns/op` (`Decrypt`), and `65.6 µs/op` (`Status` capability probe + self-test) on `swtpm`. |
| **3. Node-Loss & Disaster Recovery Escrow Drill** | `TestTPM2DisasterRecoveryEscrow` & Phase 6 CLI workflow | **PASS** | Exported PBKDF2-SHA256 (`600,000` iterations) + AES-256-GCM escrow bundle, terminated origin `swtpm`, recovered onto fresh replacement `swtpm`, and decrypted original ciphertexts; wrong passphrases rejected. |
| **4. OS Upgrade Safety vs. PCR Binding** | `TestTPM2PCRPolicyBindingAndDefaultSafety` | **PASS** | Default policy (`pcrPolicy.enabled: false`, ADR-8) survives `TPM2_PCRExtend` on PCR 7; opt-in `pcrPolicy.enabled: true` (`pcrs: [7]`) enforces PCR matching and blocks `Unseal` on PCR change. |

---

## 2. Observed Benchmark Results (`swtpm`, `Intel(R) Core(TM) Ultra 9 185H`)

Command:

```bash
go test -run '^$' -bench=BenchmarkTPM2 -benchmem -benchtime=200ms ./internal/providers/tpm2
```

| Operation | Throughput / Latency | Memory / Allocs | Notes |
| --- | --- | --- | --- |
| `Encrypt` (`BenchmarkTPM2Encrypt-22`) | `752.2 ns/op` | `624 B/op`, `8 allocs/op` | Random nonce + in-memory AES-256-GCM sealed KEK (`kleidi-kms-plugin_v<N>_<ts>` AAD) |
| `Decrypt` (`BenchmarkTPM2Decrypt-22`) | `316.6 ns/op` | `128 B/op`, `3 allocs/op` | Historical + active `KeyID` lookup + AES-256-GCM open |
| `Status` (`BenchmarkTPM2Status-22`) | `65575 ns/op` (~`65.6 µs`) | `7377 B/op`, `88 allocs/op` | Live `TPM2_GetCapability` hardware probe + active AEAD self-test |

**Physical Hardware Note:** On discrete/firmware silicon TPM 2.0 chips over LPC/SPI (`/dev/tpmrm0`), `TPM2_GetCapability`, `TPM2_Create`, `TPM2_Load`, and `TPM2_Unseal` typically execute in **10–40 ms** per TPM command. Because Kleidi unseals KEKs into AES-256-GCM instances at startup/rotation and only runs `TPM2_GetCapability` during `Status()` polls (every 60s healthy / 10s unhealthy in Kubernetes), physical TPM latency does not bottleneck `Encrypt`/`Decrypt` calls or `kube-apiserver` `KMSv2KDF` traffic.

---

## 3. Supply-Chain & Deployment Trade-Offs

- **Pure Go (`CGO_ENABLED=0`) Verification:** `CGO_ENABLED=0 go build ./internal/providers/tpm2/...` builds cleanly with zero C toolchains or `libsofthsm2` runtime packages (removing all `.el9` / SoftHSM OS library dependencies for TPM-only builds once provider build splits land in Phase 3).
- **Zero Circular Boot Dependency:** `kubelet` or `systemd` can launch Kleidi against `/dev/tpmrm0` before the network stack, Vault, or `kube-apiserver` is available.
- **Zero Known CVEs:** `github.com/google/go-tpm v0.9.8` (Apache-2.0) scans with `No vulnerabilities found` in Grype (`grype dir:.` and compiled binary scans).

---

## 4. Operator Decision Matrix: Replacing Vault & SoftHSM

| Deployment Profile | Recommended Backend | Rationale |
| --- | --- | --- |
| **Standalone Linux Hosts & Single-Node / Edge Kubernetes (K3s, MicroShift)** | **Switch to `tpm2`** (replaces SoftHSM & standalone Vault) | Silicon-rooted SRK, `autoInit`, zero external infra/PKI/CGO dependencies, survives reboots cleanly. |
| **Self-Hosted 3-Node HA Control Planes (with IaC join ceremony)** | **`tpm2` with `TPM2_Duplicate`/`TPM2_Import` + offline DR escrow** (replaces SoftHSM and optionally Vault) | Eliminates Vault cold-boot dependency while keeping identical cluster KEKs across nodes; requires executing `kleidi tpm` join and escrow procedures. |
| **Enterprise / Regulated Clusters Requiring Centralized Audit, Dynamic Leases, or FIPS 140-3 Level 3 HSM** | **Keep `hvault` (mTLS `cert` Static Pod) or hardware `pkcs11`** | Vault provides centralized ACL policies, dynamic identity audit trails, and centralized Raft HA without per-node join ceremonies; physical HSMs satisfy FIPS Level 3 tamper boundaries. |

**Recommendation for `v2.0` → `v2.1+`:** Promote **`tpm2`** as Kleidi's recommended local hardware backend (`v2.0 GA`), retain **`hvault`** and **`pkcs11`** as supported backends in `v2.0`, and evaluate deprecating **SoftHSM** container init complexity in `v2.1+` once Phase 3 (`systemd` packaging + distroless `CGO_ENABLED=0` images) ships.
