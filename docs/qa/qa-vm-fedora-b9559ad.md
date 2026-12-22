# Kleidi VM Resilience & DR QA Report — Fedora Linux 45 (Server Edition) (`b9559ad`)

- **Date (UTC):** 2026-12-18T09:57:51Z
- **Target Host:** `192.168.122.241` (`Fedora Linux 45 (Server Edition)`, kernel `7.3.9-300.fc45.x86_64`, arch `amd64`)
- **Package Tested:** `kleidi_1.3.0-31-gb9559ad-dirty_linux_amd64.rpm` (installed version `1.3.0~31_gb9559ad_dirty-1`, format `rpm`)
- **TPM Device:** `crw-rw----. 1 root tss 252, 65536 Dec 18 10:53 /dev/tpmrm0`
- **MAC Engine:** `selinux:Enforcing`
- **Git Commit:** `b9559ad`
- **Summary:** **11 PASS**, **0 FAIL**, **0 SKIP**

| ID | Test Case | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `RES-01` | Baseline Health, KMSv2 Contract & Metrics | **PASS** | Active key `kleidi-kms-plugin_v2_1797587605`, KMSv2 full contract, CLI roundtrip, and Prometheus metrics healthy |
| `RES-02` | Deleted Socket Watchdog Auto-Recovery | **PASS** | PID 1687 -> 2076, socket=660; pre-deletion ciphertext decrypted |
| `RES-03` | Stale Socket File Startup Cleanup | **PASS** | Removed stale regular file cleanly, bound socket, KMSv2 + decrypt verified |
| `RES-04` | SIGKILL Crash Recovery Under Load | **PASS** | SIGKILL PID 2151 -> 2273; keystore uncorrupted, KMSv2 & decrypt restored |
| `RES-05` | Disk-Loss Keystore Backup & Restore | **PASS** | Wiped and restored /var/lib/kleidi/tpm2/keys; active SRK unsealed keys and decrypted prior ciphertext |
| `RES-06` | Offline DR Escrow & Tamper/Passphrase Guards | **PASS** | Wrong passphrase, tampered ciphertext & malformed JSON rejected with 0 keys written; clean recover decrypted ciphertext |
| `RES-07` | Wrong KLEIDI_TPM_AUTH Failure & Recovery | **PASS** | Rejected bad authValue without clobbering SRK/keys; clean restore recovered active decryption |
| `RES-08` | Concurrent Load + Live Rotation + Healthz | **PASS** | rotated_key=kleidi-kms-plugin_v3_1797587851; /healthz healthy throughout; historical & rotated envelopes decrypted |
| `RES-09` | Package Upgrade & Uninstall Preservation | **PASS** | rpm upgrade + remove + reinstall preserved configs & keystore (keys_preserved=4) |
| `RES-10` | MAC Policy Audit (selinux:Enforcing) | **PASS** | Zero denials for kleidi (selinux_denials=0) |
| `RES-11` | Full VM Reboot Persistence | **PASS** | Rebooted (2026-12-18 10:53:35 -> 2026-12-18 10:57:43); auto-started with KeyID `kleidi-kms-plugin_v3_1797587851`, decrypted pre-reboot & rotated envelopes |

Generated cleanly by [`scripts/qa/run-vm-resilience-qa.sh`](../../scripts/qa/run-vm-resilience-qa.sh) against [`docs/resilience-dr-test-matrix.md`](../resilience-dr-test-matrix.md).
