# Deploying Kleidi on Kubernetes (`v2.0`)

Kleidi supports KMSv2 (`k8s.io/kms` `v0.38.0`) for Kubernetes `v1.29+` (verified through `v1.37.0`) and ships three declarative deployment options:

1. **Helm v3 chart:** [deploy/charts/kleidi/](../deploy/charts/kleidi/)
2. **Kustomize v5 base & overlays:** [deploy/kustomize/](../deploy/kustomize/)
3. **Standalone Static Pod examples:** [deploy/k8s/](../deploy/k8s/)

## Operational Profiles: Static Pod vs. DaemonSet

Choose the operational profile that matches your control-plane lifecycle:

| Profile | Cold-Boot Safe? | When to Use |
| :--- | :--- | :--- |
| **Static Pod** (`deploymentMode=staticPod` or `overlays/static-pod/*`) | **Yes** | Self-hosted `kubeadm` or bare-metal control planes where `kubelet` starts `kleidi` directly from `/etc/kubernetes/manifests/` before `kube-apiserver` or `etcd` is reachable. |
| **DaemonSet** (`deploymentMode=daemonset` or `overlays/daemonset/*`) | No (needs API server) | Managed control planes, GitOps workflows, or post-bootstrap clusters where `DaemonSet` scheduling (`node-role.kubernetes.io/control-plane`) and `ConfigMap`/`Secret` distribution are preferred. |

> [!IMPORTANT]
> Static Pods **must** read configuration from a host file (`/opt/kleidi/config.json`) rather than a Kubernetes `ConfigMap` or `Secret`, and cannot use Vault Kubernetes ServiceAccount auth (`vault.authMethod=k8s`). The Helm chart enforces both guardrails automatically at template time.

## Host Prerequisites (`UID/GID 65532`)

All `v2.0` OCI images run as non-root `65532:65532` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, and `seccompProfile: RuntimeDefault`. Because Kubernetes `fsGroup` does not recursively change ownership of `hostPath` volumes, prepare host directories before launching Kleidi:

```bash
sudo install -d -m 0750 -o 65532 -g 65532 /tmp/kleidi
sudo chown root:65532 /opt/kleidi/config.json && sudo chmod 0640 /opt/kleidi/config.json
```

Provider-specific host notes:
- **TPM 2.0 (`tpm2`):** Create `/var/lib/kleidi/tpm2` (`0750 65532:65532`), set `supplementalGroups` / `tpm2.tssGroupId` to your node's `getent group tss` GID, and check `/dev/tpmrm0` OCI device-cgroup constraints in [docs/tpm2.md](tpm2.md) (or use native `systemd` via [docs/systemd.md](systemd.md)).
- **HashiCorp Vault (`hvault`):** Keep TLS/AppRole material readable by GID `65532` (`0640`) for Static Pods, or store in `kleidi-vault-tls` / `kleidi-vault-approle` Secrets for DaemonSets. See [docs/vault.md](vault.md).
- **SoftHSM (`softhsm`):** Create `/var/lib/softhsm/tokens` (`0750 65532:65532`). The `kleidi-kms-init` initContainer initializes the token automatically before the main container starts. See [docs/softhsm.md](softhsm.md).

## Deploying with Helm

```bash
# Default DaemonSet (pure-Go TPM 2.0)
helm upgrade --install kleidi ./deploy/charts/kleidi --namespace kube-system

# Render a cold-boot Static Pod manifest for Vault mTLS cert auth
helm template kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set deploymentMode=staticPod \
  --set provider=hvault \
  --set vault.authMethod=cert > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml

# DaemonSet with Vault Kubernetes auth + Prometheus metrics Service/ServiceMonitor
# Note: metrics.bindAddress must be non-loopback (e.g. 0.0.0.0) when metrics.service.enabled=true
helm upgrade --install kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set provider=hvault \
  --set vault.authMethod=k8s \
  --set vault.address=https://vault.example.com:8200 \
  --set metrics.bindAddress=0.0.0.0 \
  --set metrics.service.enabled=true \
  --set metrics.serviceMonitor.enabled=true
```

Starting with tagged `v2.0` releases, the Helm chart is also published to GHCR OCI (`oci://ghcr.io/beezy-dev/charts/kleidi`).

## Deploying with Kustomize

```bash
# Cold-boot Static Pod (TPM 2.0, Vault cert/AppRole, or SoftHSM)
kubectl kustomize deploy/kustomize/overlays/static-pod/tpm2 > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml

# Control-plane DaemonSet (e.g. Vault Kubernetes auth or AppRole)
kubectl apply -k deploy/kustomize/overlays/daemonset/vault-k8s
```

See [deploy/kustomize/README.md](../deploy/kustomize/README.md) for the complete overlay matrix.

## Configuring `kube-apiserver` (`EncryptionConfiguration`)

Point `--encryption-provider-config` on `kube-apiserver` to the Unix socket exposed by Kleidi:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - kms:
          apiVersion: v2
          name: kleidi
          endpoint: unix:///tmp/kleidi/kleidi-kms-plugin.socket
          timeout: 3s
      - identity: {}
```

## Multi-Node HA Control Planes & API Server Rescheduling

Each `kube-apiserver` instance shares the same **`etcd`** cluster while connecting only to its node-local Kleidi Unix socket (`/tmp/kleidi/kleidi-kms-plugin.socket` or `/run/kleidi/kleidi-kms-plugin.socket`):

- **How `KMSv2KDF` DEK caching works:** Under Kubernetes KMSv2 (`v1.29+`), `kube-apiserver` calls Kleidi `Encrypt()` once per startup/rotation to wrap a 32-byte random DEK seed and derives per-Secret DEKs locally in memory. On restart or rescheduling, `kube-apiserver` starts with a cold cache and calls local Kleidi `Decrypt()` **once per unique encrypted seed** (typically `< 1 ms` over Unix gRPC).
- **Rescheduling across joined TPM control-plane nodes:** Because all HA control-plane nodes share the same cluster KEK (`KeyID`) sealed under each node's own TPM SRK (`TPM2_Duplicate` / `TPM2_Import`), `kube-apiserver` restart or rescheduling across joined control-plane nodes is transparent with zero data loss.
- **Unjoined / replacement nodes (`"autoInit": false`):** Set `"autoInit": false` on joined HA TPM control-plane nodes after initial cluster bootstrap so a fresh or replaced node **fails closed** rather than minting an unrelated KEK. Recover via `export-srk` → `wrap-for-node` → `import-bundle` from a surviving peer, or via offline `escrow-recover`.
- **Floating control-plane pods on ephemeral workers:** Unless node provisioning automates `TPM2_Duplicate`/`TPM2_Import`, use **`hvault`** ([docs/vault.md](vault.md)) when `kube-apiserver` pods float dynamically across autoscaled worker pools.

See [docs/tpm2.md](tpm2.md) for the complete 3-node join, ordered rotation, and same-TPM vs. cross-TPM backup/restore runbooks.

## Verifying Manifests Locally

Run the automated Helm + Kustomize validation suite:

```bash
make test-k8s
```
