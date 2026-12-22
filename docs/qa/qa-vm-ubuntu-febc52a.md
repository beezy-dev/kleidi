# Kleidi VM Resilience & DR QA Report — Ubuntu 26.10 (`febc52a`)

- **Date (UTC):** 2026-12-17T21:26:56Z
- **Target Host:** `192.168.122.9` (`Ubuntu 26.10`, kernel `7.3.0-15-generic`, arch `amd64`)
- **Package Tested:** `kleidi_1.3.0-26-gfebc52a_linux_amd64.deb` (installed version `1.3.0~26-gfebc52a`, format `deb`)
- **TPM Device:** `crw-rw---- 1 tss tss 252, 65536 Dec 17 21:01 /dev/tpmrm0`
- **MAC Engine:** `apparmor`
- **Git Commit:** `febc52a`
- **Summary:** **11 PASS**, **0 FAIL**, **0 SKIP**

| ID | Test Case | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `RES-01` | Baseline Health, KMSv2 Contract & Metrics | **PASS** | Active key `kleidi-kms-plugin_v3_1797541264`, KMSv2 full contract, CLI roundtrip, and Prometheus metrics healthy |
| `RES-02` | Deleted Socket Watchdog Auto-Recovery | **PASS** | PID 1127 -> 2313, socket=660; pre-deletion ciphertext decrypted |
| `RES-03` | Stale Socket File Startup Cleanup | **PASS** | Removed stale regular file cleanly, bound socket, KMSv2 + decrypt verified |
| `RES-04` | SIGKILL Crash Recovery Under Load | **PASS** | SIGKILL PID 2412 -> 2554; keystore uncorrupted, KMSv2 & decrypt restored |
| `RES-05` | Disk-Loss Keystore Backup & Restore | **PASS** | Wiped and restored /var/lib/kleidi/tpm2/keys; active SRK unsealed keys and decrypted prior ciphertext |
| `RES-06` | Offline DR Escrow & Tamper/Passphrase Guards | **PASS** | Wrong passphrase, tampered ciphertext & malformed JSON rejected with 0 keys written; clean recover decrypted ciphertext |
| `RES-07` | Wrong KLEIDI_TPM_AUTH Failure & Recovery | **PASS** | Rejected bad authValue without clobbering SRK/keys; clean restore recovered active decryption |
| `RES-08` | Concurrent Load + Live Rotation + Healthz | **PASS** | rotated_key=kleidi-kms-plugin_v4_1797542796; /healthz healthy throughout; historical & rotated envelopes decrypted |
| `RES-09` | Package Upgrade & Uninstall Preservation | **PASS** | deb upgrade + remove + reinstall preserved configs & keystore (keys_preserved=5) |
| `RES-10` | MAC Policy Audit (apparmor) | **PASS** | Zero denials for kleidi (apparmor_denials=0) |
| `RES-11` | Full VM Reboot Persistence | **PASS** | Rebooted (2026-12-17 21:01:13 -> 2026-12-17 21:26:46); auto-started with KeyID `kleidi-kms-plugin_v4_1797542796`, decrypted pre-reboot & rotated envelopes |

Generated cleanly by [`scripts/qa/run-vm-resilience-qa.sh`](../../scripts/qa/run-vm-resilience-qa.sh) against [`docs/resilience-dr-test-matrix.md`](../resilience-dr-test-matrix.md).
