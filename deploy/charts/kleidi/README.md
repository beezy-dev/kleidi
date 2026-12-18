# Kleidi Helm Chart

Official Helm v3 chart for deploying the **Kleidi KMSv2 Provider Plugin** (`v2.0.0`) on Kubernetes control-plane nodes.

## Operational Profiles

| Profile (`deploymentMode`) | Output | Cold-Boot Safety | Use Case |
| :--- | :--- | :--- | :--- |
| `daemonset` *(default)* | `DaemonSet`, `ServiceAccount`, `ConfigMap`/`Secret`, optional `Service` & `ServiceMonitor` | Requires API server up first | Managed clusters, post-bootstrap clusters, GitOps |
| `staticPod` | Standalone `v1/Pod` (`helm template ... > /etc/kubernetes/manifests/kleidi.yaml`) | Zero dependency on `kube-apiserver`/`etcd` | Self-hosted HA `kubeadm` / bare-metal control planes |

## Quick Examples

### TPM 2.0 (Default Pure-Go Provider)

```bash
# DaemonSet install (kube-system)
helm upgrade --install kleidi ./deploy/charts/kleidi \
  --namespace kube-system

# Static Pod cold-boot manifest
helm template kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set deploymentMode=staticPod \
  --set provider=tpm2 > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml
```

### HashiCorp Vault (`k8s`, `cert`, or `approle`)

```bash
# DaemonSet with Vault Kubernetes auth
helm upgrade --install kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set provider=hvault \
  --set vault.authMethod=k8s \
  --set vault.address=https://vault.example.com:8200 \
  --set vault.vaultRole=kleidi

# DaemonSet with Vault mTLS cert auth (pre-created kleidi-vault-tls Secret)
helm upgrade --install kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set provider=hvault \
  --set vault.authMethod=cert \
  --set vault.address=https://vault.example.com:8200 \
  --set vault.tls.existingSecret=kleidi-vault-tls

# Static Pod with Vault AppRole auth
helm template kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set deploymentMode=staticPod \
  --set provider=hvault \
  --set vault.authMethod=approle > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml
```

### SoftHSMv2 / PKCS#11

```bash
helm upgrade --install kleidi ./deploy/charts/kleidi \
  --namespace kube-system \
  --set provider=softhsm \
  --set softhsm.pin="super-secret-pin"
```

Note:
- When `provider=softhsm` and `config.source=auto`, the chart automatically stores `config.json` (which contains the HSM PIN) in a `Secret` rather than a `ConfigMap`.
- When `deploymentMode=staticPod`, the chart rejects `config.source=configMap|secret` and `vault.authMethod=k8s` to preserve cold-boot safety.
- When `metrics.service.enabled=true`, set `metrics.bindAddress` to a non-loopback address (e.g., `0.0.0.0`) so Prometheus can scrape the ClusterIP Service.
- When `tpm2.privileged=true`, the chart automatically sets `allowPrivilegeEscalation: true` so the rendered `SecurityContext` passes Kubernetes API validation.

See [values.yaml](values.yaml) and [docs/kubernetes.md](../../../docs/kubernetes.md) for full configuration details and host prerequisite commands (`UID/GID 65532`).
