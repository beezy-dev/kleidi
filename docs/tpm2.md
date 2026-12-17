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
- `autoInit`: Automatically generates, mixes (`TPM2_GetRandom ^ crypto/rand`), and seals `v1` if `keyDir` is empty.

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

## Operational CLI (`kleidi tpm`)

### Single-Node Initialization & Rotation

```bash
# Pre-initialize SRK and v1 KEK (also happens automatically when autoInit=true)
kleidi-kms-plugin tpm init -configfile=/etc/kleidi/tpm2-config.json

# Rotate to a new version (old key blobs remain in keyDir for historical decryption)
kleidi-kms-plugin tpm rotate -configfile=/etc/kleidi/tpm2-config.json
```

### Multi-Node HA Control Planes (`TPM2_Duplicate` / `TPM2_Import`)

Because each node's TPM SRK is hardware-local, HA Kubernetes control planes share cluster KEKs securely across nodes without ever leaving keys unencrypted on shared storage:

1. **On joining control-plane Nodes 2 and 3**, export each node's SRK public bundle:
   ```bash
   kleidi-kms-plugin tpm export-srk -configfile=/etc/kleidi/tpm2-config.json -out=node2-srk.json
   ```
2. **On seed Node 1**, wrap the active (or specific `-key-id`) cluster KEK for each target SRK:
   ```bash
   kleidi-kms-plugin tpm wrap-for-node \
     -configfile=/etc/kleidi/tpm2-config.json \
     -target-srk=node2-srk.json \
     -out=node2-bundle.json
   ```
3. **On Nodes 2 and 3**, import the hardware-bound bundle into the node's own TPM:
   ```bash
   kleidi-kms-plugin tpm import-bundle \
     -configfile=/etc/kleidi/tpm2-config.json \
     -in=node2-bundle.json
   ```

Import safety rules:

- Importing a `keyID` that already exists in `keyDir` is **refused** (no overwrite).
- An imported key becomes active only if its version is **strictly greater** than the current active version; an equal version from an independently rotated node never displaces the active key.
- Bundles are written atomically with mode `0600`.

Repeat steps 2–3 whenever rotating a cluster KEK before updating all `kube-apiserver` instances.

### Offline Disaster Recovery Escrow

Before relying on TPM 2.0 in production, export an offline passphrase-encrypted backup (PBKDF2-SHA256, 600,000 iterations + AES-256-GCM) and store it securely off-cluster. The passphrase must be at least **16 characters**; on recovery, bundles with an iteration count outside 100,000–10,000,000 are rejected. The bundle contains the raw KEK, so treat it as top-secret material:

```bash
export KLEIDI_ESCROW_PASSPHRASE="use-a-long-unique-operator-passphrase"

# Export backup from seed node
kleidi-kms-plugin tpm escrow-export \
  -configfile=/etc/kleidi/tpm2-config.json \
  -out=kleidi-kek-v1.escrow.json

# Recover onto replacement hardware / new TPM node
kleidi-kms-plugin tpm escrow-recover \
  -configfile=/etc/kleidi/tpm2-config.json \
  -in=kleidi-kek-v1.escrow.json
```

See also [docs/resilience-dr-test-matrix.md](resilience-dr-test-matrix.md) for the single-VM, multi-VM HA, backup/restore, and hardware TPM validation matrix.
