#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CHART_DIR="${ROOT_DIR}/deploy/charts/kleidi"
KUSTOMIZE_DIR="${ROOT_DIR}/deploy/kustomize/overlays"

if ! command -v helm >/dev/null 2>&1; then
  echo "ERROR: helm is required (PATH=$PATH)" >&2
  exit 1
fi
if ! command -v kubectl >/dev/null 2>&1; then
  echo "ERROR: kubectl is required (PATH=$PATH)" >&2
  exit 1
fi
PYTHON_BIN=""
for py in python3 /usr/bin/python3; do
  if command -v "$py" >/dev/null 2>&1 && "$py" -c "import yaml" >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v "$py")"
    break
  fi
done
if [ -z "$PYTHON_BIN" ]; then
  echo "ERROR: python3 with PyYAML (import yaml) is required" >&2
  exit 1
fi

verify_manifests() {
  local label="$1"
  local expected_kind="$2"
  local expected_provider="$3"
  local expected_tag_substr="$4"
  local expected_automount="$5"
  local expected_init="$6"
  local expected_probes="$7"
  local expected_mode="${8:-kmsv2}"
  local forbid_configmap_pin="${9:-false}"
  local require_kinds="${10:-}"
  local forbid_kinds="${11:-}"

  "$PYTHON_BIN" -c '
import sys
import yaml

(
    label,
    expected_kind,
    expected_provider,
    expected_tag_substr,
    expected_automount,
    expected_init,
    expected_probes,
    expected_mode,
    forbid_configmap_pin,
    require_kinds_raw,
    forbid_kinds_raw,
) = sys.argv[1:]

docs = [d for d in yaml.safe_load_all(sys.stdin.read()) if d is not None]
assert docs, f"{label}: rendered 0 YAML documents"

kinds = [d.get("kind") for d in docs]
assert expected_kind in kinds, f"{label}: expected kind {expected_kind}, got {kinds}"

if require_kinds_raw:
    for rk in require_kinds_raw.split(","):
        assert rk in kinds, f"{label}: required kind {rk} missing from {kinds}"
if forbid_kinds_raw:
    for fk in forbid_kinds_raw.split(","):
        assert fk not in kinds, f"{label}: forbidden kind {fk} present in {kinds}"

if forbid_configmap_pin == "true":
    for d in docs:
        if d.get("kind") == "ConfigMap":
            data_str = str(d.get("data", {}))
            assert chr(34) + "pin" + chr(34) not in data_str, f"{label}: HSM pin leaked into ConfigMap"

if expected_kind == "DaemonSet":
    sas = [d for d in docs if d.get("kind") == "ServiceAccount"]
    for sa in sas:
        got_sa_auto = sa.get("automountServiceAccountToken")
        want_auto = expected_automount == "true"
        assert got_sa_auto is want_auto, (
            f"{label}: ServiceAccount automountServiceAccountToken={got_sa_auto}, want {want_auto}"
        )

workloads = [d for d in docs if d.get("kind") == expected_kind]
assert len(workloads) == 1, f"{label}: expected 1 {expected_kind}, got {len(workloads)}"
wl = workloads[0]

if expected_kind == "DaemonSet":
    pod_spec = wl["spec"]["template"]["spec"]
    want_auto = expected_automount == "true"
    pod_auto = pod_spec.get("automountServiceAccountToken")
    assert pod_auto is want_auto, (
        f"{label}: PodSpec automountServiceAccountToken={pod_auto}, want {want_auto}"
    )
else:
    pod_spec = wl["spec"]
    assert "automountServiceAccountToken" not in pod_spec, (
        f"{label}: staticPod should not set automountServiceAccountToken"
    )

pod_sec = pod_spec.get("securityContext", {})
assert pod_sec.get("runAsNonRoot") is True, f"{label}: runAsNonRoot != true"
assert pod_sec.get("runAsUser") == 65532, f"{label}: runAsUser != 65532"
assert pod_sec.get("runAsGroup") == 65532, f"{label}: runAsGroup != 65532"
assert pod_sec.get("fsGroup") == 65532, f"{label}: fsGroup != 65532"
assert pod_sec.get("seccompProfile", {}).get("type") == "RuntimeDefault", (
    f"{label}: seccompProfile != RuntimeDefault"
)

containers = pod_spec.get("containers", [])
init_containers = pod_spec.get("initContainers", [])
assert len(containers) >= 1, f"{label}: missing containers"

for c in containers + init_containers:
    cname = c["name"]
    csec = c.get("securityContext", {})
    if csec.get("privileged") is True:
        assert csec.get("allowPrivilegeEscalation") is not False, (
            f"{label}: container {cname} privileged=true conflicts with allowPrivilegeEscalation=false"
        )
    else:
        assert csec.get("allowPrivilegeEscalation") is False, (
            f"{label}: container {cname} allowPrivilegeEscalation != false"
        )
    assert csec.get("readOnlyRootFilesystem") is True, (
        f"{label}: container {cname} readOnlyRootFilesystem != true"
    )
    drops = csec.get("capabilities", {}).get("drop", [])
    assert "ALL" in drops, f"{label}: container {cname} missing capabilities.drop=[ALL]"

main = containers[0]
main_image = main.get("image", "")
assert expected_tag_substr in main_image, (
    f"{label}: image {main_image} missing {expected_tag_substr}"
)
args = main.get("args", [])
assert f"-provider={expected_provider}" in args, (
    f"{label}: args {args} missing -provider={expected_provider}"
)
assert f"-mode={expected_mode}" in args, (
    f"{label}: args {args} missing -mode={expected_mode}"
)

if expected_init == "true":
    assert any(ic.get("name") == "kleidi-kms-init" for ic in init_containers), (
        f"{label}: expected kleidi-kms-init initContainer"
    )
else:
    assert not init_containers, f"{label}: unexpected initContainers {init_containers}"

has_live = "livenessProbe" in main
has_ready = "readinessProbe" in main
if expected_probes == "true":
    assert has_live and has_ready, f"{label}: expected livenessProbe & readinessProbe"
else:
    assert not has_live and not has_ready, f"{label}: probes should be omitted when metrics disabled"

print(f"PASS: {label}")
' "$label" "$expected_kind" "$expected_provider" "$expected_tag_substr" \
    "$expected_automount" "$expected_init" "$expected_probes" "$expected_mode" \
    "$forbid_configmap_pin" "$require_kinds" "$forbid_kinds"
}

echo "=== Helm strict lint & template matrix ==="
helm lint --strict "${CHART_DIR}"

helm template kleidi "${CHART_DIR}" -n kube-system \
  | verify_manifests "helm:default-tpm2-ds" DaemonSet tpm2 "pure-v2.0.0" false false true kmsv2 false "ServiceAccount,ConfigMap" "Secret,Pod"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set deploymentMode=staticPod --set provider=tpm2 \
  | verify_manifests "helm:tpm2-staticpod" Pod tpm2 "pure-v2.0.0" false false true kmsv2 false "" "DaemonSet,ServiceAccount,ConfigMap,Secret"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set provider=hvault --set vault.authMethod=k8s \
  | verify_manifests "helm:vault-k8s-ds" DaemonSet hvault "pure-v2.0.0" true false true kmsv2 false "ServiceAccount,ConfigMap"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set provider=hvault --set vault.authMethod=cert --set vault.tls.existingSecret=kleidi-vault-tls \
  | verify_manifests "helm:vault-cert-ds" DaemonSet hvault "pure-v2.0.0" false false true kmsv2 false "ServiceAccount,ConfigMap"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set deploymentMode=staticPod --set provider=hvault --set vault.authMethod=cert \
  | verify_manifests "helm:vault-cert-staticpod" Pod hvault "pure-v2.0.0" false false true kmsv2 false "" "DaemonSet,ConfigMap,Secret"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set provider=hvault --set vault.authMethod=approle --set vault.tls.existingSecret=kleidi-vault-tls --set vault.approle.existingSecret=kleidi-vault-approle \
  | verify_manifests "helm:vault-approle-ds" DaemonSet hvault "pure-v2.0.0" false false true kmsv2 false "ServiceAccount,ConfigMap"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set deploymentMode=staticPod --set provider=hvault --set vault.authMethod=approle \
  | verify_manifests "helm:vault-approle-staticpod" Pod hvault "pure-v2.0.0" false false true kmsv2 false "" "DaemonSet,ConfigMap,Secret"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set provider=softhsm --set softhsm.pin=test-pin \
  | verify_manifests "helm:softhsm-ds" DaemonSet softhsm "hsm-v2.0.0" false true true kmsv2 true "ServiceAccount,Secret" "ConfigMap"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set deploymentMode=staticPod --set provider=softhsm \
  | verify_manifests "helm:softhsm-staticpod" Pod softhsm "hsm-v2.0.0" false true true kmsv2 false "" "DaemonSet,ConfigMap,Secret"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set mode=both --set metrics.bindAddress=0.0.0.0 --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true \
  | verify_manifests "helm:metrics-servicemonitor" DaemonSet tpm2 "pure-v2.0.0" false false true both false "Service,ServiceMonitor"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set provider=tpm2 --set tpm2.privileged=true \
  | verify_manifests "helm:tpm2-privileged-ds" DaemonSet tpm2 "pure-v2.0.0" false false true kmsv2 false "ServiceAccount,ConfigMap" "Secret,Pod"

helm template kleidi "${CHART_DIR}" -n kube-system \
  --set metrics.enabled=false \
  | verify_manifests "helm:metrics-disabled" DaemonSet tpm2 "pure-v2.0.0" false false false kmsv2 false "" "Service,ServiceMonitor"

echo "=== Helm negative schema & guardrail checks ==="
for neg_args in \
  "--set provider=bogus" \
  "--set deploymentMode=staticPod --set config.source=configMap" \
  "--set deploymentMode=staticPod --set provider=hvault --set vault.authMethod=k8s" \
  "--set metrics.service.enabled=true" \
  "--set socket.mode=0777"; do
  # shellcheck disable=SC2086
  if helm template kleidi "${CHART_DIR}" ${neg_args} >/dev/null 2>&1; then
    echo "FAIL: expected failure for helm template ${neg_args}" >&2
    exit 1
  fi
  echo "PASS: rejected invalid args (${neg_args})"
done

echo "=== Helm package check ==="
PKG_TMP="$(mktemp -d)"
trap 'rm -rf "$PKG_TMP"' EXIT
helm package "${CHART_DIR}" --destination "${PKG_TMP}" >/dev/null
ls -lh "${PKG_TMP}"/kleidi-*.tgz

echo "=== Kustomize overlay checks ==="
kubectl kustomize "${KUSTOMIZE_DIR}/static-pod/tpm2" \
  | verify_manifests "kustomize:static-pod/tpm2" Pod tpm2 "pure-v2.0.0" false false true
kubectl kustomize "${KUSTOMIZE_DIR}/static-pod/vault-cert" \
  | verify_manifests "kustomize:static-pod/vault-cert" Pod hvault "pure-v2.0.0" false false true
kubectl kustomize "${KUSTOMIZE_DIR}/static-pod/vault-approle" \
  | verify_manifests "kustomize:static-pod/vault-approle" Pod hvault "pure-v2.0.0" false false true
kubectl kustomize "${KUSTOMIZE_DIR}/static-pod/softhsm" \
  | verify_manifests "kustomize:static-pod/softhsm" Pod softhsm "hsm-v2.0.0" false true true

kubectl kustomize "${KUSTOMIZE_DIR}/daemonset/tpm2" \
  | verify_manifests "kustomize:daemonset/tpm2" DaemonSet tpm2 "pure-v2.0.0" false false true kmsv2 false "ServiceAccount"
kubectl kustomize "${KUSTOMIZE_DIR}/daemonset/vault-k8s" \
  | verify_manifests "kustomize:daemonset/vault-k8s" DaemonSet hvault "pure-v2.0.0" true false true kmsv2 false "ServiceAccount"
kubectl kustomize "${KUSTOMIZE_DIR}/daemonset/vault-cert" \
  | verify_manifests "kustomize:daemonset/vault-cert" DaemonSet hvault "pure-v2.0.0" false false true kmsv2 false "ServiceAccount"
kubectl kustomize "${KUSTOMIZE_DIR}/daemonset/vault-approle" \
  | verify_manifests "kustomize:daemonset/vault-approle" DaemonSet hvault "pure-v2.0.0" false false true kmsv2 false "ServiceAccount"
kubectl kustomize "${KUSTOMIZE_DIR}/daemonset/softhsm" \
  | verify_manifests "kustomize:daemonset/softhsm" DaemonSet softhsm "hsm-v2.0.0" false true true kmsv2 false "ServiceAccount"

echo "ALL HELM AND KUSTOMIZE CHECKS PASSED"
