# Migrating from Kleidi `v1.3.x` to `v2.0.0`

Kleidi `v2.0.0` modernizes the KMSv2 server, promotes **TPM 2.0** to a first-class pure-Go backend, hardens container images to non-root minimal bases, adds native `systemd` / `.deb` / `.rpm` packaging, and introduces standalone Linux encryption (`kleidi.crypto.v1`).

---

## 1. Go Module Import Path (`/v2`)

Go consumers importing Kleidi packages must update their module dependency to v2:

```go
// v1.3.x
import "github.com/beezy-dev/kleidi/..."

// v2.0.0
import "github.com/beezy-dev/kleidi/v2/..."
```

CLI binary invocations and flags remain backward compatible with `v1.3.x` (`-listen`, `-provider`, `-configfile`, `-debugmode`), with new optional flags (`-mode`, `-socket-mode`, `-metrics-addr`, `-otlp-endpoint`, `-otlp-protocol`, `-otlp-insecure`).

---

## 2. Container Image Tags & Non-Root Permissions (`65532:65532`)

| Image | `v1.3.x` | `v2.0.0` | Notes |
| :--- | :--- | :--- | :--- |
| Pure-Go (`TPM 2.0` + `Vault`) | `vault-latest` (`centos:stream9`, root) | `pure-latest` / `vault-latest` (`distroless/static-debian13:nonroot`, `65532:65532`) | ~21 MB static binary, 0 OS packages; `-provider=softhsm` is intentionally disabled in CGO-free builds |
| SoftHSM / PKCS#11 | `hsm-latest` (`centos:stream9`, root) | `hsm-latest` (`debian:bookworm-slim`, `65532:65532`) | Hardened non-root; ensure host volumes (`/tmp/kleidi`, `/var/lib/softhsm/tokens`, config JSON) are readable/writable by UID/GID `65532` |
| SoftHSM Init | `kleidi-kms-init:hsm-latest` | `kleidi-kms-init:hsm-latest` (`debian:bookworm-slim`, `65532:65532`) | Entrypoint runs `/usr/local/bin/init-softhsm.sh /opt/kleidi/config.json` |

Review updated Static Pod manifests under [deploy/k8s/](../deploy/k8s/) (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`).

---

## 3. Kubernetes Auth vs. Static Pods / `systemd`

- **Self-hosted control planes (Vault):** Migrate from the `k8s`-auth DaemonSet ([configuration/k8s/deploy/dset-kleidi-kms.yaml](../configuration/k8s/deploy/dset-kleidi-kms.yaml)) to either:
  - A control-plane Static Pod with mTLS `cert` auth ([deploy/k8s/vault-static-pod.yaml](../deploy/k8s/vault-static-pod.yaml)) or `approle` auth, or
  - Host `systemd` service ([docs/systemd.md](systemd.md)) ordered `Before=kubelet.service`.
- **Dynamic TLS cert rotation:** Vault mTLS client certificates (`VAULT_CLIENT_CERT`/`VAULT_CLIENT_KEY` or JSON `clientCert`/`clientKey`) now hot-reload on disk changes without restarting Kleidi.

---

## 4. SoftHSM Multi-Key Rotation

Configure `activeKeyLabel` and `keyLabels` in your SoftHSM JSON config to rotate AES-GCM keys with zero downtime while retaining read access to older secrets:

```json
{
  "tokenLabel": "kleidi-kms-plugin",
  "pin": "1234",
  "path": "/usr/lib64/softhsm/libsofthsm.so",
  "activeKeyLabel": "kleidi-v2",
  "keyLabels": ["kleidi-kms-plugin", "kleidi-v2"]
}
```

---

## 5. Adopting TPM 2.0 (Single-Node & HA Control Planes)

See [docs/tpm2.md](tpm2.md) and [docs/tpm2-evaluation.md](tpm2-evaluation.md) for:
- Bootstrapping SRK + sealed versioned KEKs on `/dev/tpmrm0` (`kleidi tpm init`)
- Zero-downtime rotation (`kleidi tpm rotate`)
- Multi-node control-plane cluster distribution (`export-srk`, `wrap-for-node`, `import-bundle`) and encrypted offline DR escrow (`escrow-export`, `escrow-recover`).
- Kubernetes Storage Version Migration after switching providers in `EncryptionConfiguration`.
