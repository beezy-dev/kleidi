# Kleidi Kustomize Base & Overlays

This directory provides modular Kustomize v5 bases and overlays for deploying Kleidi on Kubernetes control-plane nodes in either operational profile:

- **`static-pod`** — Renders a standalone `v1/Pod` for `/etc/kubernetes/manifests/` (zero dependency on `kube-apiserver` or etcd at cold boot).
- **`daemonset`** — Renders an `apps/v1/DaemonSet` + `ServiceAccount` targeted at `node-role.kubernetes.io/control-plane` (useful for managed or already-bootstrapped clusters).

## Host Prerequisites (`UID/GID 65532`)

Kubernetes `fsGroup` does not recursively re-own `hostPath` volumes. Before starting Kleidi on control-plane nodes, prepare host paths with group/user `65532`:

```bash
sudo install -d -m 0750 -o 65532 -g 65532 /tmp/kleidi
sudo chown root:65532 /opt/kleidi/config.json && sudo chmod 0640 /opt/kleidi/config.json
```

Provider-specific host setup:
- **TPM 2.0 (`tpm2`):** `sudo install -d -m 0750 -o 65532 -g 65532 /var/lib/kleidi/tpm2` and update `supplementalGroups` to match `getent group tss | cut -d: -f3`. See [../../docs/tpm2.md](../../docs/tpm2.md) for `/dev/tpmrm0` container device-cgroup caveats (or native `systemd` deployment).
- **SoftHSM (`softhsm`):** `sudo install -d -m 0750 -o 65532 -g 65532 /var/lib/softhsm/tokens`.
- **Vault mTLS / AppRole (`static-pod`):** ensure `/etc/kleidi/tls` and `/etc/kleidi/vault` files are readable by GID `65532` (`0640`).
- **Vault mTLS / AppRole (`daemonset`):** create `kleidi-vault-tls` (and `kleidi-vault-approle`) Secrets in `kube-system` before applying.

## Usage

### Static Pod Rendering (Cold-Boot Safe)

```bash
# TPM 2.0
kubectl kustomize deploy/kustomize/overlays/static-pod/tpm2 > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml

# HashiCorp Vault (mTLS cert auth)
kubectl kustomize deploy/kustomize/overlays/static-pod/vault-cert > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml

# HashiCorp Vault (AppRole auth)
kubectl kustomize deploy/kustomize/overlays/static-pod/vault-approle > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml

# SoftHSMv2
kubectl kustomize deploy/kustomize/overlays/static-pod/softhsm > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml
```

### DaemonSet Application

```bash
# HashiCorp Vault (Kubernetes auth — automounts ServiceAccount token)
kubectl apply -k deploy/kustomize/overlays/daemonset/vault-k8s

# HashiCorp Vault (mTLS cert auth)
kubectl apply -k deploy/kustomize/overlays/daemonset/vault-cert

# HashiCorp Vault (AppRole auth)
kubectl apply -k deploy/kustomize/overlays/daemonset/vault-approle

# TPM 2.0
kubectl apply -k deploy/kustomize/overlays/daemonset/tpm2

# SoftHSMv2
kubectl apply -k deploy/kustomize/overlays/daemonset/softhsm
```

## Pinning Immutable Tags

In production, always pin release tags (e.g., `pure-v2.0.0`, `hsm-v2.0.0`) or digests in a downstream overlay `kustomization.yaml`:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - https://github.com/beezy-dev/kleidi//deploy/kustomize/overlays/static-pod/vault-cert?ref=v2.0.0
images:
  - name: ghcr.io/beezy-dev/kleidi-kms-plugin
    newTag: pure-v2.0.0
```
