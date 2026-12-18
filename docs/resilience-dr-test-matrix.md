# Kleidi TPM 2.0 Resilience, Backup, Restore & DR Test Matrix

This matrix defines the repeatable verification procedures for **Kleidi `v2.0`** operating on Linux (`systemd` + `.deb` / `.rpm`) with TPM 2.0 (`/dev/tpmrm0`). It is organized into three progressive scopes:

1. **Single-VM Resilience, Backup/Restore & Fault Injection (`RES-01` – `RES-11`)** — automated across Debian/Ubuntu (`.deb`) and RHEL/Rocky/Fedora (`.rpm`) hosts by [`scripts/qa/run-vm-resilience-qa.sh`](../scripts/qa/run-vm-resilience-qa.sh).
2. **Multi-VM HA & Cross-TPM DR (`HA-01` – `HA-04`)** — validates `TPM2_Duplicate` / `TPM2_Import` cluster KEK sharing and hardware-replacement recovery between two distinct TPMs.
3. **Hardware TPM & Platform Policy (`HW-01` – `HW-04`)** — validates physical silicon `/dev/tpmrm0` handle safety, latency/throughput benchmarks, opt-in PCR binding drift/recovery, and OS/kernel upgrades.

---

## 1. Single-VM Resilience, Backup/Restore & Fault Injection (`RES-01` – `RES-11`)

Run against any `.deb` or `.rpm` VM configured with `kleidi.service` (`-mode=both -metrics-addr=127.0.0.1:9090`):

```bash
./scripts/qa/run-vm-resilience-qa.sh --host <vm-ip> --user <ssh-user> [--reboot]
```

| ID | Test Case | Procedure | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`RES-01`** | **Baseline Health, KMSv2 Contract & Metrics** | Run `kmsclient -mode=full`, `kleidi-kms-plugin status/encrypt/decrypt`, and query `http://127.0.0.1:9090/healthz` & `/metrics`. | `kleidi.service` active (`Type=notify`), `/healthz` returns `ok`, KMSv2 contract + 16-worker stress pass, `kleidi_kms_*` metrics exported, baseline `vN` ciphertext envelope saved (`0600`). |
| **`RES-02`** | **Deleted Socket Watchdog Auto-Recovery** | Delete `/run/kleidi/kleidi-kms-plugin.socket` while the daemon is running. Wait for Kleidi's 10s socket watchdog + `systemd` `Restart=on-failure` (`RestartSec=5s`). | Service exits cleanly and restarts with a **new PID**, recreates the socket (`0660 kleidi:kleidi`), `/healthz` returns `ok`, and baseline ciphertext decrypts cleanly. |
| **`RES-03`** | **Stale Socket Startup Cleanup** | Stop `kleidi.service`, create a regular stale file at `/run/kleidi/kleidi-kms-plugin.socket`, then start `kleidi.service`. | Daemon removes the stale file, binds a fresh Unix socket cleanly, enters `active` state, and serves `Encrypt`/`Decrypt`. |
| **`RES-04`** | **`SIGKILL` (`kill -9`) Crash Under Load** | Launch concurrent KMSv2 `kmsclient -mode=full` traffic in parallel while sending `SIGKILL` (`kill -9`) to the active `kleidi-kms-plugin` PID. Reset `StartLimitBurst` cleanly and wait for `systemd` restart. | Service recovers automatically with a new PID, atomic `0600` keystore files in `/var/lib/kleidi/tpm2/keys/` remain uncorrupted, and pre-existing envelopes + post-crash `kmsclient` pass. |
| **`RES-05`** | **Disk-Loss Keystore Backup & Restore (Same TPM)** | Archive `/var/lib/kleidi/tpm2/keys/` (`tar`), stop `kleidi.service`, wipe `/var/lib/kleidi/tpm2/keys/*`, restore the tarball, and start `kleidi.service`. | Service starts cleanly against the intact TPM SRK (`0x81000001`), preserves `KeyID`, and decrypts historical + active ciphertexts byte-for-byte. |
| **`RES-06`** | **Offline DR Escrow & Tamper / Wrong-Passphrase Guards** | Run `kleidi tpm escrow-export`, then test `escrow-recover` into an isolated temporary `keyDir` with: (1) wrong passphrase, (2) 1-byte tampered ciphertext, (3) malformed JSON. Finally recover with the valid passphrase into that isolated `keyDir` and run direct `-provider=tpm2 decrypt`. | All 3 negative recovery attempts exit non-zero and leave the temp `keyDir` completely empty (`0` files). Valid recovery succeeds (`0600` keys written) and decrypts the active ciphertext offline via direct provider mode. |
| **`RES-07`** | **Wrong `KLEIDI_TPM_AUTH` Failure Mode & Recovery** | Back up `/etc/kleidi/kleidi.env`, replace `KLEIDI_TPM_AUTH` with an invalid passphrase, restart `kleidi.service`, inspect failure state, then restore `/etc/kleidi/kleidi.env` + `systemctl reset-failed` + start. | Daemon fails fast without clobbering the persistent SRK (`0x81000001`) or sealed blobs in `/var/lib/kleidi/tpm2/keys/`; restoring the valid passphrase immediately restores `active` state and decryption. |
| **`RES-08`** | **Concurrent `/dev/tpmrm0` Load + Live Rotation** | Drive concurrent KMSv2 load while invoking `kleidi tpm rotate` and polling `/healthz` every 250ms; restart daemon so `Status()` advertises the new `KeyID`, encrypt a new payload, and decrypt both historical (`vN`) and rotated (`vN+1`) ciphertexts. | `/dev/tpmrm0` resource manager completes rotation without deadlocks, `/healthz` responds throughout, rotated `KeyID` increments cleanly, and historical + active envelopes both decrypt. |
| **`RES-09`** | **Package Upgrade & Uninstall Preservation** | Re-install/upgrade the `.deb` (`dpkg -i --force-confdef --force-confold`) or `.rpm` (`rpm -Uvh --replacepkgs`), then remove (`dpkg -r` / `rpm -e`) and reinstall + enable `kleidi.service`. | Custom `/etc/kleidi/config.json`, `/etc/kleidi/kleidi.env`, and `/var/lib/kleidi/tpm2/keys/` survive both upgrade and package removal untouched; re-installed service immediately decrypts prior secrets. |
| **`RES-10`** | **MAC Policy Audit (AppArmor / SELinux)** | On Ubuntu/Debian inspect `dmesg` / `journalctl` for `apparmor="DENIED"`; on RHEL/Rocky/Fedora inspect `ausearch -m avc` / `getenforce` for `kleidi` denials. | Zero MAC denials associated with `/usr/bin/kleidi-kms-plugin`, `/dev/tpmrm0`, `/run/kleidi`, `/var/lib/kleidi`, or `127.0.0.1:9090`. |
| **`RES-11`** | **Full VM Reboot Persistence (`--reboot`)** | Capture `uptime -s`, issue `sudo systemctl reboot`, wait for SSH recovery, verify `kleidi.service` auto-started, `/healthz=ok`, active `KeyID` unchanged, and pre-reboot ciphertexts + `kmsclient -mode=full` succeed. | VM reboots cleanly, `kleidi.service` starts automatically before/alongside `multi-user.target`, persistent SRK & sealed keys survive reboot, and all historical + active ciphertexts decrypt. |

---

## 2. Multi-VM HA & Cross-TPM DR Matrix (`HA-01` – `HA-04`)

Executed once both the `.deb` (Ubuntu) and `.rpm` (RHEL/Rocky/Fedora) TPM 2.0 VMs are running:

| ID | Test Case | Procedure | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`HA-01`** | **Cross-Node HA Join (`TPM2_Duplicate`/`TPM2_Import`)** | Export Node 2 SRK (`export-srk`), wrap Node 1 active KEK for Node 2 (`wrap-for-node`), import on Node 2 (`import-bundle`), start Node 2 `kleidi.service`. Encrypt on Node 1 -> decrypt on Node 2, and encrypt on Node 2 -> decrypt on Node 1. | Both nodes advertise identical `KeyID`; cross-node KMSv2 and `kleidi.crypto.v1` envelopes decrypt identically on both nodes. |
| **`HA-02`** | **Live HA Key Rotation Choreography** | Rotate Node 1 (`tpm rotate` -> `vN+1`), run `wrap-for-node` for `vN+1`, run `import-bundle` on Node 2, restart both daemons cleanly, encrypt with `vN+1`, and verify both nodes decrypt `vN` and `vN+1`. | Both nodes advance cleanly to `vN+1` while preserving backward decryption for `vN`. |
| **`HA-03`** | **Overwrite & Anti-Downgrade Protection** | Attempt to re-import an already-present `KeyID` on Node 2, and attempt to import a lower-version key (`v1` when active is `v2`). | Duplicate `keyID` import is refused; equal/lower version never overwrites or displaces the higher active `KeyID` in `active.json`. |
| **`HA-04`** | **Cross-TPM Hardware Replacement DR & Stolen-Backup Negative Test** | (a) Copy `/var/lib/kleidi/tpm2/keys/*` raw from Node 1 onto Node 2 (different SRK) without `import-bundle` or `escrow-recover` and start/decrypt. (b) Wipe Node 2 keys and run `kleidi tpm escrow-recover` using Node 1's offline escrow bundles (`v1`, `v2`). | (a) Direct disk copy **fails** unseal (proves sealed blobs are hardware-bound to Node 1 SRK). (b) Offline `escrow-recover` succeeds on Node 2's TPM and decrypts Node 1 ciphertexts identically. |

---

## 3. Hardware TPM & Platform Policy Matrix (`HW-01` – `HW-04`)

Executed on host TPM passthrough and physical nodes with hardware TPM 2.0 chips.

For non-destructive, zero-reboot verification of `HW-01` – `HW-03` directly on a workstation or server without touching pre-existing persistent SRKs, system packages, or UEFI PCR 7:

```bash
sudo ./scripts/qa/run-hw-tpm-qa.sh
```

| ID | Test Case | Procedure | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **`HW-01`** | **Persistent Handle Inspection & Custom `srkHandle`** | Inspect `TPM2_GetCapability` persistent handles before touching a physical TPM. Refuse if the dedicated test handle (default `0x81000081`) already exists; run full lifecycle (init, `Encrypt`, `Rotate`, `ExportEscrow`, `RecoverFromEscrow`) on that isolated handle and evict it cleanly on exit. | Existing host handles (e.g. `0x81000001`) are untouched; custom `srkHandle` operates cleanly and persistent handle table matches pre-test state after cleanup. |
| **`HW-02`** | **Physical Silicon Latency & Throughput Benchmark** | Run `100` `Status()` (`TPM2_GetCapability`), `Encrypt()`, `Decrypt()`, `5` cold `Rotate()` / `NewServiceWithConfig()` unseals, and `20` KMSv2 gRPC full cycles against physical `/dev/tpmrm0`, recording min/p50/p95/avg/max latencies. | Latencies recorded in [`docs/qa/`](qa/) and [`docs/tpm2-evaluation.md`](tpm2-evaluation.md); stays well within Kubernetes KMSv2 `3s` timeout. |
| **`HW-03`** | **Opt-In PCR Binding Drift & Recovery** | Seal a test key with `pcrPolicy.enabled: true` on debug PCR 16 (only if initially all-zero), confirm unseal succeeds, extend PCR 16 (`TPM2_PCRExtend`), confirm unseal fails, recover via `escrow-recover`, and reset PCR 16 (`TPM2_PCRReset`). | TPM hardware rejects unseal on PCR mismatch (zero silent corruption); offline DR escrow restores access; SHA-256 PCR 16 returns to all zeros on exit. |
| **`HW-04`** | **OS / Kernel Upgrade + Reboot Verification** | Perform `apt upgrade` / `dnf update` updating kernel/initrd and reboot a dedicated physical node configured with default non-PCR-brittle policy (`pcrPolicy.enabled: false`). | `kleidi.service` auto-starts after kernel upgrade and decrypts all prior secrets with zero lockout. |
