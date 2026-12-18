# kleidi KMS provider plugin for Kubernetes

## Why? 
The traditional credentials handling practices enforce a clear separation of concerns between application and infrastructure teams.   
However, Kubernetes centralized credentials through the ```secret``` and ```configmap``` API objects within ```etcd``` with an encryption layer. 

More here [Security](docs/exposures.md) or with [Kubernetes Secrets Handbook](https://www.amazon.com/Kubernetes-Secrets-Handbook-production-grade-management/dp/180512322X)

## How?
Kubernetes introduces a KMS plugin framework to support access to an external security (hardware or software) module and enable an envelope encryption practice. 
The Kubernetes API server will encrypt plaintext data with a data key, request kleidi to encrypt the data key with a third-party key, and store all the encrypted payload in ```etcd```. 
Reading the payload will require access to the third-party provider via Kleidi.

## Current state
* KMSv2 (`k8s.io/kms` `v0.37.4`) with Kubernetes 1.29 and onwards (tested up to `v1.37.0`), plus Standalone Linux gRPC (`kleidi.crypto.v1`) and CLI `status`/`encrypt`/`decrypt` (`github.com/beezy-dev/kleidi/v2`), built on Go `1.27.5`.
* **TPM 2.0 primary provider** (`github.com/google/go-tpm`, pure Go `CGO_ENABLED=0`) with `/dev/tpmrm0`, versioned sealed KEKs, `TPM2_Duplicate`/`TPM2_Import` HA cluster distribution, and offline DR escrow.
* PKCS#11 interface to [SoftHSM](https://www.opendnssec.org/softhsm/) via `github.com/eclipse-keypont/crypto11` (`v1.6.8`) with multi-key rotation and round-trip health probes.
* HashiCorp Vault Community/Enterprise integration (`github.com/hashicorp/vault/api` `v1.23.0`) supporting Kubernetes auth, mTLS Certificate auth with dynamic client cert reload, AppRole auth, background `LifetimeWatcher` renewal, and transit key rotation.

More here: [Implementation](docs/architecture.md)

## Development, Testing & Security Scanning

* Static checks: `make vet` (`go vet ./...`)
* Static security scan: `make gosec` (`go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 ./...`)
* Unit tests: `make test` (`go test -race -v ./...`)
* Binary build (pure-Go TPM 2.0 + Vault): `CGO_ENABLED=0 go build -trimpath -o kleidi-kms-plugin ./cmd/kleidi`
* Binary build (full CGO, adds SoftHSM / PKCS#11): `CGO_ENABLED=1 GO111MODULE=on go build -trimpath -o kleidi-kms-plugin ./cmd/kleidi`
* Linux `.deb` / `.rpm` / `.tar.gz` packages: `make pkg` (`./scripts/build-packages.sh`)
* Container images: `make build` (`./prdContainerBuild.sh`)
* Vulnerability scan: `make scan` (`grype dir:.`)
* Kubernetes Helm & Kustomize lint/validation: `make test-k8s` (`./scripts/qa/test-k8s-manifests.sh`)
* Docs site & package repo verification: `make test-site` (`python3 site/test_site.py`)
* VM Resilience & DR QA (`.deb` / `.rpm` over SSH): [`./scripts/qa/run-vm-resilience-qa.sh`](scripts/qa/run-vm-resilience-qa.sh) ([Test Matrix](docs/resilience-dr-test-matrix.md))
* Full E2E QA suite: `make qa` (`./scripts/qa/run-e2e-qa.sh`; needs `podman`, `kubectl`, `grype`, `swtpm`, network; writes `docs/qa/qa-<commit>.md`)
* TPM 2.0 only E2E QA: `make qa-tpm2` (`./scripts/qa/run-tpm2-qa.sh`; needs only `go`, `swtpm`, `curl`)
* Automated CI/CD: [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`go vet`, `gosec`, `NOTICE` check, pure-Go & CGO tests/builds, `systemd` + `swtpm` package verification, hardened container builds & Grype scans) and [`.github/workflows/release.yml`](.github/workflows/release.yml) (multi-arch OCI releases, SBOMs, Cosign signing, GoReleaser `.deb`/`.rpm`/`.tar.gz`)

# Deployments

* **User Documentation & Signed APT/DNF Repo:** [https://kleidi.beezy.dev](https://kleidi.beezy.dev) (`v2.x` Latest, `v1.x` Maintenance, `/apt`, `/rpm`, source in [site/](site/))
* [Kubernetes Deployment Guide (Helm, Kustomize & Static Pods)](docs/kubernetes.md), [Helm Chart](deploy/charts/kleidi/), and [Kustomize Overlays](deploy/kustomize/)
* [`systemd` & Linux Packaging (`.deb` / `.rpm` / Immutable OS)](docs/systemd.md) & [deploy/systemd/](deploy/systemd/)
* [Standalone Linux Mode & CLI (`kleidi.crypto.v1`)](docs/standalone.md)
* [Migrating from `v1.3.x` to `v2.0.0`](docs/migration-v2.md)
* [TPM 2.0 Primary Provider](docs/tpm2.md) & [Vault/HSM Replacement Evaluation](docs/tpm2-evaluation.md)
* [Hardened Non-Root Static Pod Manifests](deploy/k8s/) ([TPM 2.0](deploy/k8s/tpm2-static-pod.yaml), [Vault mTLS](deploy/k8s/vault-static-pod.yaml), [SoftHSM](deploy/k8s/softhsm-static-pod.yaml))
* [HashiCorp Vault Implementation](docs/vault.md)
* [SoftHSM Implementation](docs/softhsm.md)

## Future state (`v2.1+`)
* [Kleidi v2 Architecture & Plan](kleidiv2.md)
* Cloud KMS integrations (AWS KMS, Azure Key Vault, GCP KMS)
* Delinea/Thycotic integration


## Additional collaterals

### Code of Conduct
We believe in a space for everyone and we embrace the following [code of conduct](docs/code_of_conduct.md).

### Contributing
The essence of open source is sharing and contributing to knowledge. The guidelines are available [here](docs/contributing.md).

### Security
We take security and trust seriously. If you believe that you have found a security issue in this project, *please disclose responsibly the details by following the [security policy](docs/security.md). 


## Origin of kleidi
<img align="right" src="https://beezy.dev/images/DALL-E-kleid%C3%AD_comic_strip.png" width="25%">

Initially, [romdalf](https://github.com/romdalf) founded [Trousseau](https://trousseau.io) in 2019 and released a production-grade KMSv1 provider plugin during his tenure at Ondat.  

With the Kubernetes project moving to KMSv2 stable at 1.29 and KMSv1 being deprecated since 1.27, a decision needed to be made regarding rewriting the plugin, leading to the creation of kleidi.

The origin is Greek, and the meaning is "key". (Source: [Wikipedia](https://en.wiktionary.org/wiki/%CE%BA%CE%BB%CE%B5%CE%B9%CE%B4%CE%AF))

<br clear="left"/>
<br clear="left"/>

