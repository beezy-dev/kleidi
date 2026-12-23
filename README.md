# Kleidi `v2.0` — KMSv2 & Standalone Host Encryption Provider

**Zero-trust envelope encryption for Kubernetes (`k8s.io/kms v0.38.0`) and standalone Linux hosts (`kleidi.crypto.v1`) backed by pure-Go TPM 2.0, HashiCorp Vault Transit, or SoftHSM / PKCS#11.**

> **Online Documentation & Signed Linux Repositories:** [https://kleidi.beezy.dev](https://kleidi.beezy.dev)  
> [v2.x Docs](https://kleidi.beezy.dev/v2/) · [v1.x Docs (Maintenance)](https://kleidi.beezy.dev/v1/) · [Roadmap](https://kleidi.beezy.dev/roadmap/) · [APT & DNF Packages](https://kleidi.beezy.dev/packages/) · [v2.x Changelog & Notice](https://kleidi.beezy.dev/v2/#changelog)

---

## Why & How?

Kubernetes centralizes credentials inside `etcd` (`Secret` / `ConfigMap` objects). Kleidi implements the **Kubernetes KMSv2 specification** (`KEP-3299` / `KMSv2KDF`) and a **standalone Linux gRPC/CLI API** (`kleidi.crypto.v1`) so encryption keys stay rooted in hardware or an external KMS:

- **`kube-apiserver`** wraps a 32-byte random DEK seed once per startup/rotation via Kleidi, caches it in memory, and derives per-Secret DEKs locally with HKDF-SHA256.
- **Standalone Linux hosts & services** encrypt and decrypt JSON envelopes (`kleidi.crypto.v1`, up to 16 MiB) over a restricted Unix socket (`0600`/`0660`) or directly via CLI.
- All three backends sit behind a single **`core.Provider`** interface with `11/11` KMSv2 spec compliance, Prometheus `/metrics` & `/healthz`, OpenTelemetry W3C Trace Context + optional OTLP gRPC/HTTP export, and `systemd` `sd_notify`.

More context: [Security Exposures](docs/exposures.md) · [Kubernetes Secrets Handbook](https://www.amazon.com/Kubernetes-Secrets-Handbook-production-grade-management/dp/180512322X)

---

## Architecture

![Kleidi v2.0 Unified Runtime and Provider Architecture](docs/images/arch-v2-overview.svg)

For the 3-node HA control-plane TPM 2.0 key-sharing & offline DR escrow topology, see [docs/images/arch-v2-tpm2-ha.svg](docs/images/arch-v2-tpm2-ha.svg) and [docs/architecture.md](docs/architecture.md).

---

## What's New in `v2.0`

- **Pure-Go TPM 2.0 Primary Provider (`CGO_ENABLED=0`):** Uses `github.com/google/go-tpm v0.9.8` against `/dev/tpmrm0` (or `swtpm` in CI), with versioned sealed AES-256-GCM KEKs, `TPM2_Duplicate`/`TPM2_Import` multi-node HA distribution, and offline PBKDF2-SHA256 (`600,000` iterations) DR escrow.
- **Unified Daemon & Standalone Linux Mode (`-mode=kmsv2|standalone|both`):** Serves Kubernetes KMSv2 and/or `kleidi.crypto.v1.CryptoService` alongside `status`, `encrypt`, and `decrypt` CLI subcommands.
- **Hardened Non-Root Containers (`65532:65532`):** ~21 MB pure-Go distroless image (`pure-` / `vault-`) and hardened non-root SoftHSM image (`hsm-` + `kleidi-kms-init`), multi-arch (`linux/amd64`, `linux/arm64`), Cosign-signed with SPDX SBOMs.
- **Native Linux Packaging & `systemd`:** `.deb`, `.rpm`, and immutable-OS `.tar.gz` with `Type=notify` `kleidi.service` (`5.6 MEDIUM`), `sysusers.d` (`kleidi:tss`), `tmpfiles.d`, and GPG-signed APT/DNF feeds at [kleidi.beezy.dev/packages](https://kleidi.beezy.dev/packages/).
- **Vault & SoftHSM Upgrades:** Vault AppRole auth, dynamic zero-restart TLS client cert reload, background `LifetimeWatcher`, strict `Decrypt` `KeyID` ↔ ciphertext verification, and SoftHSM multi-label key rotation (`activeKeyLabel` + `keyLabels[]`) with live AEAD health probing.
- **Observability:** Prometheus `/metrics`, live provider-backed `/healthz`, structured `uid` logging, W3C `TraceContext`/`Baggage`, and optional OTLP gRPC/HTTP trace export (`-otlp-endpoint`, `-otlp-protocol`, `-otlp-insecure`).
- **Kubernetes Packaging:** Helm v3 chart (`deploy/charts/kleidi/`) with strict JSON schema & cold-boot `staticPod` guards, plus Kustomize v5 base and 9 overlays (`deploy/kustomize/`).

---

## Provider Matrix

| Backend | Root of Trust | Build / Runtime | Key Rotation & HA | Availability |
| :--- | :--- | :--- | :--- | :--- |
| **TPM 2.0 (`tpm2`)** | Hardware/vTPM SRK + sealed AES-256-GCM KEK (+ optional PCR 7) | Pure Go (`CGO_ENABLED=0`), distroless or host `systemd` | Versioned KEKs, `TPM2_Duplicate`/`Import` HA, offline DR escrow | `v2.x` (Primary) |
| **HashiCorp Vault (`hvault`)** | Vault Transit engine | Pure Go (`CGO_ENABLED=0`), distroless or host `systemd` | Transit `/rotate`, native HA, `cert` (live TLS reload), `approle`, `k8s` auth | `v1.x` & `v2.x` |
| **SoftHSM / PKCS#11 (`softhsm`)** | PKCS#11 token / hardware HSM | `CGO_ENABLED=1` (`-tags pkcs11`) + `libsofthsm2` | `v2.0` multi-label rotation (`activeKeyLabel` + `keyLabels[]`) | `v1.x` & `v2.x` |

---

## Quick Start

### 1. Linux Host Package (`.deb` / `.rpm`)

```bash
# Debian / Ubuntu (signed APT repo)
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://kleidi.beezy.dev/gpg.asc | sudo tee /etc/apt/keyrings/kleidi.asc >/dev/null
cat <<'EOF' | sudo tee /etc/apt/sources.list.d/kleidi.sources >/dev/null
Types: deb
URIs: https://kleidi.beezy.dev/apt
Suites: stable
Components: main
Architectures: amd64 arm64
Signed-By: /etc/apt/keyrings/kleidi.asc
EOF
sudo apt-get update && sudo apt-get install -y kleidi
```

For RHEL, Rocky, Fedora (DNF/RPM), immutable OS tarballs, and Cosign verification, see [kleidi.beezy.dev/packages](https://kleidi.beezy.dev/packages/) or [docs/systemd.md](docs/systemd.md).

### 2. Kubernetes (Helm v3 / Kustomize v5 / Static Pods)

```bash
# DaemonSet via GHCR OCI Helm chart
helm upgrade --install kleidi oci://ghcr.io/beezy-dev/charts/kleidi \
  --version 2.0.0 --namespace kube-system

# Cold-boot Static Pod manifest for kubeadm control planes
helm template kleidi oci://ghcr.io/beezy-dev/charts/kleidi --version 2.0.0 \
  --namespace kube-system --set deploymentMode=staticPod --set provider=tpm2 \
  > /etc/kubernetes/manifests/kleidi-kms-plugin.yaml
```

See [docs/kubernetes.md](docs/kubernetes.md), [deploy/charts/kleidi/](deploy/charts/kleidi/), [deploy/kustomize/](deploy/kustomize/), and [deploy/k8s/](deploy/k8s/).

### 3. Standalone Linux CLI (`kleidi.crypto.v1`)

```bash
kleidi-kms-plugin status  -socket=/run/kleidi/kleidi-kms-plugin.socket
kleidi-kms-plugin encrypt -socket=/run/kleidi/kleidi-kms-plugin.socket -in app.env -out app.env.enc
kleidi-kms-plugin decrypt -socket=/run/kleidi/kleidi-kms-plugin.socket -in app.env.enc -out app.env.dec
```

See [docs/standalone.md](docs/standalone.md).

### 4. Container Images (`linux/amd64`, `linux/arm64`, non-root `65532:65532`)

- `ghcr.io/beezy-dev/kleidi-kms-plugin:pure-v2.0.0` (distroless, `tpm2` + `hvault`)
- `ghcr.io/beezy-dev/kleidi-kms-plugin:vault-v2.0.0` (distroless, `hvault`)
- `ghcr.io/beezy-dev/kleidi-kms-plugin:hsm-v2.0.0` + `ghcr.io/beezy-dev/kleidi-kms-init:hsm-v2.0.0` (`softhsm`)

---

## Documentation & Guides

| Topic | Online | Repository |
| :--- | :--- | :--- |
| **Documentation Portal** | [kleidi.beezy.dev](https://kleidi.beezy.dev) | [site/](site/) |
| **v2.x User Guide & Changelog** | [kleidi.beezy.dev/v2/](https://kleidi.beezy.dev/v2/) | [docs/architecture.md](docs/architecture.md) · [site/v2/NOTICE.txt](site/v2/NOTICE.txt) |
| **v1.x Maintenance Guide (`release-1.3`)** | [kleidi.beezy.dev/v1/](https://kleidi.beezy.dev/v1/) | [site/v1/NOTICE.txt](site/v1/NOTICE.txt) |
| **Roadmap (`v2.0 GA` → `v2.3+`)** | [kleidi.beezy.dev/roadmap/](https://kleidi.beezy.dev/roadmap/) | [kleidiv2.md](kleidiv2.md) |
| **APT / DNF Repo & Cosign** | [kleidi.beezy.dev/packages/](https://kleidi.beezy.dev/packages/) | [docs/systemd.md](docs/systemd.md) |
| **Migrating `v1.3.x` → `v2.0.0`** | [v2 Migration](https://kleidi.beezy.dev/v2/#migration) | [docs/migration-v2.md](docs/migration-v2.md) |
| **TPM 2.0 Guide, HA & Evaluation** | [v2 Providers](https://kleidi.beezy.dev/v2/#providers) | [docs/tpm2.md](docs/tpm2.md) · [docs/tpm2-evaluation.md](docs/tpm2-evaluation.md) |
| **HashiCorp Vault & SoftHSM** | [v2 Providers](https://kleidi.beezy.dev/v2/#providers) | [docs/vault.md](docs/vault.md) · [docs/softhsm.md](docs/softhsm.md) |
| **Kubernetes & Standalone Linux** | [Kubernetes](https://kleidi.beezy.dev/v2/#kubernetes) · [CLI](https://kleidi.beezy.dev/v2/#standalone) | [docs/kubernetes.md](docs/kubernetes.md) · [docs/standalone.md](docs/standalone.md) |
| **Resilience & DR Test Matrix** | [Resilience & DR](https://kleidi.beezy.dev/v2/#resilience) | [docs/resilience-dr-test-matrix.md](docs/resilience-dr-test-matrix.md) |

---

## Development, Testing & Security Scanning

- Static checks: `make vet` (`go vet ./...`)
- Static security scan: `make gosec` (`gosec ./...`)
- Reachability vulnerability scan: `make vulncheck` (`govulncheck` for pure-Go and CGO)
- Unit tests (with race detector): `make test` (`go test -race -v ./...`)
- Script unit tests: `make test-scripts` (`scripts/test_notice_gen.py`)
- Vulnerability scan: `make scan` (`grype dir:.`)
- Third-party notice & license gate: `make notice-check` ([NOTICE](NOTICE) · [site/v2/NOTICE.txt](site/v2/NOTICE.txt) · [LICENSE](LICENSE))
- Pure-Go build (`tpm2` + `hvault`): `CGO_ENABLED=0 go build -trimpath -o kleidi-kms-plugin ./cmd/kleidi`
- Full CGO build (adds `softhsm` / PKCS#11): `CGO_ENABLED=1 go build -trimpath -o kleidi-kms-plugin ./cmd/kleidi`
- Linux packages (`.deb` / `.rpm` / `.tar.gz`): `make pkg` (`scripts/build-packages.sh`)
- Container images: `make build` (`prdContainerBuild.sh`)
- Helm & Kustomize validation: `make test-k8s` (`scripts/qa/test-k8s-manifests.sh`)
- Docs site validation: `make test-site` (`python3 site/test_site.py`)
- Standalone TPM 2.0 E2E QA (`swtpm`): `make qa-tpm2` (`scripts/qa/run-tpm2-qa.sh`)
- VM Resilience & DR QA (`.deb` / `.rpm` over SSH): [`scripts/qa/run-vm-resilience-qa.sh`](scripts/qa/run-vm-resilience-qa.sh)
- Physical Hardware TPM 2.0 QA (zero-reboot): [`scripts/qa/run-hw-tpm-qa.sh`](scripts/qa/run-hw-tpm-qa.sh)
- Full 8-phase E2E QA suite: `make qa` (`scripts/qa/run-e2e-qa.sh`)
- CI/CD workflows: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) · [`.github/workflows/release.yml`](.github/workflows/release.yml) · [`.github/workflows/pages.yml`](.github/workflows/pages.yml)

---

## Roadmap (`v2.1+`)

See the full forward-looking plan at **[https://kleidi.beezy.dev/roadmap/](https://kleidi.beezy.dev/roadmap/)** and [kleidiv2.md](kleidiv2.md):

- **`v2.0.0` GA:** Multi-VM cross-TPM HA (`HA-01`–`HA-04`), physical kernel upgrade + reboot (`HW-04`), signed GA tag & APT/DNF feed.
- **`v2.1`:** `kleidi tpm list`/`prune`, signed `TPM2_PolicyAuthorize` PCR policies, `KEP-4192` Storage Version Migrator hooks, standalone Go/Python SDKs.
- **`v2.2`:** Pure-Go Cloud & Enterprise KMS backends (AWS KMS, Azure Key Vault, Google Cloud KMS, Delinea).
- **`v2.3+`:** Default provider evaluation (`tpm2`), SoftHSM container simplification review, remote attestation & fleet join automation.

---

## Governance & Security

- **Code of Conduct:** [docs/code_of_conduct.md](docs/code_of_conduct.md)
- **Contributing:** [docs/contributing.md](docs/contributing.md)
- **Security Policy:** [docs/security.md](docs/security.md)
- **Dependency Posture & License Audit:** [docs/dependency-posture.md](docs/dependency-posture.md)
- **License:** Apache-2.0 ([LICENSE](LICENSE) · [NOTICE](NOTICE))

---

## Origin of kleidi

<img align="right" src="https://beezy.dev/images/DALL-E-kleid%C3%AD_comic_strip.png" width="25%" alt="Kleidi comic strip illustration">

Initially, [romdalf](https://github.com/romdalf) founded [Trousseau](https://trousseau.io) in 2019 and released a production-grade KMSv1 provider plugin during his tenure at Ondat.

With the Kubernetes project moving to KMSv2 stable at 1.29 and KMSv1 being deprecated since 1.27, a decision needed to be made regarding rewriting the plugin, leading to the creation of kleidi.

The origin is Greek, and the meaning is "key". (Source: [Wiktionary](https://en.wiktionary.org/wiki/%CE%BA%CE%BB%CE%B5%CE%B9%CE%B4%CE%AF))

<br clear="left"/>
<br clear="left"/>
