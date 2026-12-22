# Kleidi Hardware TPM 2.0 QA Report — biggy

- **Date (UTC):** 2026-12-18T10:18:05Z
- **Host:** `biggy` (Ubuntu 26.04.1 LTS, kernel `7.3.4-070304-generic`, `linux/amd64`)
- **TPM Device:** `/dev/tpmrm0`
- **TPM Hardware:** Manufacturer `STM`, Vendor `ST33KTPM2XSPI`, Family `2.0`, Firmware `9.256.0.0`
- **Dedicated Test SRK Handle:** `0x81000081` (temporary; evicted on exit)
- **Pre-Test Persistent Handles:** `0x81000001, 0x81010001, 0x81800000, 0x81800001`
- **Post-Test Persistent Handles:** `0x81000001, 0x81010001, 0x81800000, 0x81800001` (exact match: `true`)
- **Debug PCR 16 Clean After Exit:** `true`

## Test Matrix Results

| ID | Test Case | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `HW-01` | Persistent Handle Safety & Custom srkHandle Lifecycle | **PASS** | SRK 0x81000081 (persistent); v1=kleidi-kms-plugin_v1_1797589085 -> v2=kleidi-kms-plugin_v2_1797589085; historical+active+escrow decrypt OK |
| `HW-02` | Physical Silicon Latency & Throughput Benchmark | **PASS** | 100 iters Status p50=1.4ms (max=1.55ms); KMSv2 full cycle p50=1.96ms (p95=2.59ms, max=3.19ms) |
| `HW-03` | Opt-In PCR 16 Drift, Escrow Recovery & Reset | **PASS** | PCR 16 match OK -> extend blocked TPM2_Unseal -> offline escrow recovered kleidi-kms-plugin_v1_1797589095 cleanly -> PCR 16 reset verified |

## Silicon Latency Benchmarks

| Operation | Samples | Min | p50 | p95 | Avg | Max |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct Status() [TPM2_GetCapability] | 100 | 1.14 ms | 1.40 ms | 1.42 ms | 1.34 ms | 1.55 ms |
| Direct Encrypt() [AES-256-GCM] | 100 | 362 ns | 421 ns | 3.90 µs | 741 ns | 4.89 µs |
| Direct Decrypt() [AES-256-GCM] | 100 | 235 ns | 244 ns | 341 ns | 495 ns | 16.27 µs |
| Cold Rotate() [TPM2_GetRandom+Create] | 5 | 29.60 ms | 29.97 ms | 31.02 ms | 30.11 ms | 31.02 ms |
| Cold Startup [TPM2_Load+Unseal x7] | 5 | 1484.17 ms | 1488.31 ms | 1492.63 ms | 1488.23 ms | 1492.63 ms |
| KMSv2 gRPC Full Cycle (20 iters) | 20 | 1.73 ms | 1.96 ms | 2.59 ms | 2.08 ms | 3.19 ms |

Generated cleanly (zero reboot, zero persistent handle/PCR residue) by [`scripts/qa/run-hw-tpm-qa.sh`](../../scripts/qa/run-hw-tpm-qa.sh) against [`docs/resilience-dr-test-matrix.md`](../resilience-dr-test-matrix.md).
