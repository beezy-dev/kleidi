# TPM 2.0 Provider (`tpm2` / `tpm`)

Kleidi's TPM 2.0 backend uses pure-Go [`github.com/google/go-tpm`](https://github.com/google/go-tpm) (`CGO_ENABLED=0`, Apache-2.0) to protect Kubernetes KMSv2 DEK seeds (or standalone secrets) with hardware-backed TPM 2.0 Storage Root Keys (SRKs).

For the architectural comparison against HashiCorp Vault and SoftHSM / PKCS#11, see [TPM 2.0 Evaluation Report](tpm2-evaluation.md) and [kleidiv2.md](../kleidiv2.md).

---

## Prerequisites

- **Hardware / vTPM:** Linux TPM 2.0 resource manager device `/dev/tpmrm0` (typically group `tss` with mode `0660`).
- **Software Emulator (Dev / CI):** `swtpm` + `swtpm-tools` via `unix:///path/to/swtpm.sock` or `tcp://127.0.0.1:2321`.
- **Key Storage Directory:** A persistent local directory (default `/var/lib/kleidi/tpm2/keys`, created with `0700` permissions) storing versioned TPM-sealed KEK JSON blobs and `active.json`.

---

## Configuration

Sample config ([configuration/kleidi/tpm2-config.json](../configuration/kleidi/tpm2-config.json)):

```json
{
  "device": "/dev/tpmrm0",
  "keyDir": "/var/lib/kleidi/tpm2/keys",
  "srkHandle": "0x81000001",
  "authValueFile": "/etc/kleidi/tpm-auth",
  "pcrPolicy": {
    "enabled": false,
    "bank": "sha256",
    "pcrs": [7]
  },
  "autoInit": true
}
```

- `device`: `/dev/tpmrm0` (hardware), `unix:///path/to/swtpm.sock`, or `swtpm+tcp://host:port`.
- `keyDir`: Stores `<keyID>.json` sealed key records and `active.json`.
- `srkHandle`: Persistent ECC P-256 SRK handle (`0x81000001` default). Created automatically if absent.
- `authValueFile`: Optional path to a file (mode `0600`, e.g. a mounted Kubernetes Secret) holding the TPM object `authValue`; trailing newlines are trimmed. **Preferred** over `authValueEnv`, since environment variables are readable via `/proc/<pid>/environ`. The file must exist and be non-empty, otherwise startup fails (keys are never silently sealed without the authValue).
- `authValueEnv`: Optional environment variable name supplying the `authValue`. Used only when `authValueFile` is unset.
- `pcrPolicy`: Defaults to `enabled: false` (ADR-8) so routine Linux kernel/initrd updates do not lock out `etcd` decryption. Enable `pcrs: [7]` when binding to UEFI Secure Boot state.
- `autoInit`: Automatically generates, mixes (`TPM2_GetRandom ^ crypto/rand`), and seals `v1` if `keyDir` is empty. Keep `true` for standalone hosts or initial seed bootstrap; **set `"autoInit": false` on all joined HA control-plane nodes** once bootstrapped so an unjoined or replaced node fails closed instead of minting an incompatible split-brain KEK.

- Emulator transports (`unix://`, `tcp://`, `swtpm+*`) log a warning at startup; they must not be used in production.

### Key storage guarantees

- Key records and `active.json` are written atomically (temp file, `fsync`, rename, directory `fsync`) with mode `0600`.
- If `Rotate` cannot persist the new active pointer, the new record is removed so disk and memory never diverge.
- A record whose filename does not match its `keyID`, or two records with the same `keyID`, abort startup.
- The SRK is only created when the persistent handle is absent (`TPM_RC_HANDLE`); any other `ReadPublic` error (busy, locality, lockout) is surfaced instead of creating a mismatched SRK.
- `/healthz` waits at most 2s for the TPM lock; while a long operation such as rotation holds the TPM, the probe falls back to the in-memory AEAD self-test instead of stalling.
- AES-256-GCM uses random 96-bit nonces; rotate keys well before ~2^32 messages per key (NIST SP 800-38D).

---

## Running as Kubernetes KMSv2 Plugin

```bash
kleidi-kms-plugin \
  -provider=tpm2 \
  -configfile=/etc/kleidi/tpm2-config.json \
  -listen=unix:///tmp/kleidi/kleidi-kms-plugin.socket \
  -socket-mode=0600 \
  -metrics-addr=127.0.0.1:9090
```

`-provider=tpm` is accepted as an alias for `-provider=tpm2`.

---

## How 3-Node HA & KMSv2 Rescheduling Work

In a 3-node Kubernetes HA control plane (CP-1, CP-2, CP-3), every `kube-apiserver` instance shares the same **`etcd`** database while communicating exclusively over its **local** Kleidi Unix domain socket (`/run/kleidi/kleidi-kms-plugin.socket` or `/tmp/kleidi/kleidi-kms-plugin.socket`).

Under **KMSv2 + `KMSv2KDF`** (Kubernetes `v1.29+`), `kube-apiserver` uses an in-memory DEK seed cache:

- **`Encrypt()`** wraps a single 32-byte random seed via Kleidi once at API server startup/key rotation, then derives per-Secret DEKs locally with HKDF-SHA256.
- **`Decrypt()`** is called only on startup or cache miss — **once per unique encrypted seed**, not once per Secret.
- **`Status()`** is polled every 60s when healthy (10s when unhealthy) with a 3s RPC timeout. On discrete `STM ST33KTPM2XSPI` hardware, `Status()` executes in `1.40 ms` p50 and full KMSv2 gRPC roundtrips execute in `1.96 ms` p50 (~1,000× headroom below the 3s budget).

Because any control-plane node may read Secrets written by any other node, all HA control-plane Kleidi instances must share the **same cluster KEK bytes and `KeyID`**, each independently sealed to its own node's TPM SRK via `TPM2_Duplicate` / `TPM2_Import`.

| Scenario | Behavior with `kleidi` (`tpm2`) | Operator Action Required |
| :--- | :--- | :--- |
| **1. `kube-apiserver` restarts or reschedules onto a joined CP node** | **Seamless, zero data loss.** The local Kleidi daemon already unsealed the matching cluster KEK (`KeyID`) from that node's TPM SRK; `kube-apiserver` warms its DEK seed cache on first reads (`< 1 ms` per unique seed). | None (automatic). |
| **2. New control-plane node or hardware replacement (unjoined TPM)** | With **`"autoInit": false`**, Kleidi **fails closed** instead of minting an incompatible random KEK. (`"autoInit": true` on an unjoined HA node would cause split-brain decryption failures across nodes.) | Join from a surviving peer (`export-srk` → `wrap-for-node` → `import-bundle`) or recover from offline escrow (`escrow-recover`). |
| **3. Cluster key rotation (`vN` → `vN+1`)** | If one node advertises `vN+1` before peers hold it, other `kube-apiserver` instances cannot decrypt Secrets wrapped with `vN+1`. | Wrap & import `vN+1` onto all peers **before** restarting `kleidi` across nodes to advertise `vN+1`. |
| **4. Floating / ephemeral `kube-apiserver` pods across dynamic workers** | Static TPM joins do not follow arbitrary autoscaled worker nodes automatically. | Automate `TPM2_Duplicate` / `TPM2_Import` during node provisioning, or use **`hvault`** ([vault.md](vault.md)). |

---

## Operational CLI (`kleidi tpm`)

### Single-Node Initialization & Rotation

```bash
# Pre-initialize SRK and v1 KEK (also happens automatically when autoInit=true)
kleidi-kms-plugin tpm init -configfile=/etc/kleidi/tpm2-config.json

# Rotate to a new version (old key blobs remain in keyDir for historical decryption)
kleidi-kms-plugin tpm rotate -configfile=/etc/kleidi/tpm2-config.json
```

### Multi-Node HA Control Planes (`TPM2_Duplicate` / `TPM2_Import`)

Because each node's TPM SRK is hardware-local, HA control planes share cluster KEKs without ever leaving keys unencrypted on shared storage. Always ensure **`"autoInit": false`** is set in `/etc/kleidi/config.json` (or `/opt/kleidi/config.json`) on joining/replacement HA nodes before starting Kleidi.

#### Joining a New or Replacement Control-Plane Node

1. **On the new/joining node (Node N)** with `"autoInit": false`, export its TPM SRK public bundle:
   ```bash
   sudo -u kleidi kleidi-kms-plugin tpm export-srk \
     -configfile=/etc/kleidi/config.json \
     -out=/tmp/nodeN-srk.json
   ```
2. **On an existing seed/surviving node (Node 1)**, wrap **every active and still-referenced historical** `KeyID` for `nodeN-srk.json`:
   ```bash
   # List sealed KeyIDs currently present on Node 1
   sudo ls /var/lib/kleidi/tpm2/keys/

   # Wrap each KeyID (omit -key-id to wrap the active key)
   sudo -u kleidi kleidi-kms-plugin tpm wrap-for-node \
     -configfile=/etc/kleidi/config.json \
     -target-srk=/tmp/nodeN-srk.json \
     -key-id=kleidi-kms-plugin_v1_1797500000 \
     -out=/tmp/nodeN-v1-bundle.json

   sudo -u kleidi kleidi-kms-plugin tpm wrap-for-node \
     -configfile=/etc/kleidi/config.json \
     -target-srk=/tmp/nodeN-srk.json \
     -out=/tmp/nodeN-active-bundle.json
   ```
3. **Transfer bundles securely (`0600`) to Node N and import** (import older versions before the active version, or specify active explicitly):
   ```bash
   sudo -u kleidi kleidi-kms-plugin tpm import-bundle \
     -configfile=/etc/kleidi/config.json \
     -in=/tmp/nodeN-v1-bundle.json

   sudo -u kleidi kleidi-kms-plugin tpm import-bundle \
     -configfile=/etc/kleidi/config.json \
     -in=/tmp/nodeN-active-bundle.json

   # Shred temporary duplicate bundles once imported
   rm -f /tmp/nodeN-srk.json /tmp/nodeN-*-bundle.json
   ```
4. **Start Kleidi on Node N** and verify every control-plane node advertises the **exact same active `KeyID`**:
   ```bash
   sudo -u kleidi kleidi-kms-plugin status -provider=tpm2 -configfile=/etc/kleidi/config.json
   sudo systemctl enable --now kleidi.service
   ```

Import safety rules:

- Importing a `keyID` that already exists in `keyDir` is **refused** (no overwrite).
- An imported key becomes active only if its version is **strictly greater** than the current active version; an equal version from an independently rotated node never displaces the active key.
- Bundles are written atomically with mode `0600`.

#### 3-Node Key Rotation Choreography

1. **Rotate on Seed Node 1** (`kleidi-kms-plugin tpm rotate`) to generate & seal `vN+1` while keeping `vN` decryptable (do **not** restart `kleidi` on Node 1 yet).
2. **Distribute `vN+1` to Nodes 2 & 3** via `export-srk` (if not archived) → `wrap-for-node` → `import-bundle` so every control-plane node holds `vN+1`.
3. **Restart `kleidi` rolling across all 3 nodes** (`systemctl restart kleidi.service` or Static Pod rollout) so every node begins advertising `vN+1` via `Status()`.
4. **Allow `kube-apiserver` to pick up `vN+1`** (within 60s `Status()` poll) and re-encrypt Secrets in `etcd` (`kubectl get secrets --all-namespaces -o json | kubectl replace -f -`) if retiring `vN`.
5. **Export offline escrow for `vN+1`**, and optionally remove unreferenced historical `vN` files once no `etcd` object uses `vN` (keeping historical key count small also keeps cold-start TPM unseal fast—~212 ms/KEK on discrete ST33K silicon).

---

## Backup & Restore Playbook

Kleidi `tpm2` separates **filesystem backup (same TPM)** from **offline escrow DR (replacement TPM)**:

### Tier 1 — Same-TPM Disk Backup & Restore (OS Reinstall / Disk Replacement)

Sealed JSON files in `/var/lib/kleidi/tpm2/keys/` are hardware-bound to the local chip's persistent SRK (`0x81000001`). Restoring these files works **only on the same physical or virtual TPM** whose SRK sealed them (copying raw `/var/lib/kleidi/tpm2/keys/` to a *different* node's TPM fails `TPM2_Load`/`TPM2_Unseal` by design).

```bash
# Backup (as root; keep archive permissions 0600)
sudo tar -C / -czf /root/kleidi-same-tpm-backup.tgz \
  etc/kleidi/config.json etc/kleidi/kleidi.env var/lib/kleidi/tpm2/keys
sudo chmod 0600 /root/kleidi-same-tpm-backup.tgz

# Restore on same host/TPM after disk replacement or OS reinstall
sudo systemctl stop kleidi.service
sudo tar -C / -xzf /root/kleidi-same-tpm-backup.tgz
sudo chown -R root:kleidi /etc/kleidi && sudo chmod 0750 /etc/kleidi && sudo chmod 0640 /etc/kleidi/config.json /etc/kleidi/kleidi.env
sudo chown -R kleidi:kleidi /var/lib/kleidi/tpm2 && sudo chmod 0700 /var/lib/kleidi/tpm2 /var/lib/kleidi/tpm2/keys
sudo systemctl start kleidi.service
```

### Tier 2 — Cross-TPM Disaster Recovery (Motherboard / TPM Failure)

Before relying on TPM 2.0 in production (and after every key rotation), export an **offline passphrase-encrypted escrow bundle** (PBKDF2-SHA256 with `600,000` iterations + AES-256-GCM) for every active and historical `KeyID` still referenced in `etcd`. Store the bundles **off-cluster** and store the `>= 16`-character passphrase separately in your secret vault/break-glass safe. Recovery rejects bundles with iteration counts outside `100,000`–`10,000,000` and writes zero files if the passphrase is wrong or ciphertext is tampered.

```bash
export KLEIDI_ESCROW_PASSPHRASE="use-a-long-unique-operator-passphrase"

# 1. Export backup bundles for active (and any needed historical) KeyIDs
sudo -u kleidi -E kleidi-kms-plugin tpm escrow-export \
  -configfile=/etc/kleidi/config.json \
  -out=/root/kleidi-kek-active.escrow.json

# Optional historical version export:
sudo -u kleidi -E kleidi-kms-plugin tpm escrow-export \
  -configfile=/etc/kleidi/config.json \
  -key-id=kleidi-kms-plugin_v1_1797500000 \
  -out=/root/kleidi-kek-v1.escrow.json

# 2. Recover onto replacement hardware / fresh node TPM (recover oldest -> newest so highest becomes active)
sudo systemctl stop kleidi.service
sudo -u kleidi -E kleidi-kms-plugin tpm escrow-recover \
  -configfile=/etc/kleidi/config.json \
  -in=/root/kleidi-kek-v1.escrow.json

sudo -u kleidi -E kleidi-kms-plugin tpm escrow-recover \
  -configfile=/etc/kleidi/config.json \
  -in=/root/kleidi-kek-active.escrow.json

sudo systemctl enable --now kleidi.service
```

See also [docs/resilience-dr-test-matrix.md](resilience-dr-test-matrix.md) for the single-VM, multi-VM HA, backup/restore, and hardware TPM validation matrix.
