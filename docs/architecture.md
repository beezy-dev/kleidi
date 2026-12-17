# Implementation

## kleidi  
kleidi has bootstrapped a code base from the [Kubernetes mock KMS plugin](https://github.com/kubernetes/kms/tree/master/internal/plugins/_mock). This provides a PKCS#11 interface for a local software HSM like [SoftHSM](https://www.opendnssec.org/softhsm/) as well as a HashiCorp Vault Transit provider.

The code provides the following:   
* KMSv2 (`k8s.io/kms/apis/v2`) and Standalone Linux (`kleidi.crypto.v1.CryptoService`) selectable via `-mode=kmsv2|standalone|both`, plus CLI subcommands (`status`, `encrypt`, `decrypt`).
* Unified `core.Provider` runtime with Prometheus `/metrics` & `/healthz`, OpenTelemetry trace propagation, explicit socket permissions (`0600`/`0660`), and native `systemd` `sd_notify` lifecycle (`READY=1`/`STOPPING=1`).
* **TPM 2.0 first-class provider** (`github.com/google/go-tpm`, pure Go `CGO_ENABLED=0`) supporting `/dev/tpmrm0` and `swtpm`, SRK + sealed versioned KEKs, `TPM2_Duplicate`/`TPM2_Import` cluster HA distribution, and offline DR escrow.
* HashiCorp Vault provider supporting Kubernetes auth (`k8s`), mTLS Certificate auth (`cert`) with live TLS client cert reload (`GetClientCertificate`), AppRole auth (`approle`), background `LifetimeWatcher` token renewal, retry handling, and transit key rotation.
* PKCS#11 interface to SoftHSM via `github.com/eclipse-keypont/crypto11` (CGO-enabled builds) with multi-key label rotation and AEAD round-trip health checks.
* Split non-root OCI images (`gcr.io/distroless/static-debian13:nonroot` for pure-Go `TPM 2.0` + `Vault`; hardened `debian:bookworm-slim` non-root `65532:65532` for SoftHSM), hardened Static Pod manifests (`deploy/k8s/`), and native `systemd` `.deb`/`.rpm`/`.tar.gz` packaging (`deploy/systemd/`).
* Structured logging subsystem via `go.uber.org/zap`.

### Runtime & Key Dependencies

| Component | Package / Version | Purpose |
| :--- | :--- | :--- |
| Go Toolchain | `1.27.5` | Language runtime and standard library |
| Kubernetes KMS | `k8s.io/kms` `v0.37.4` | KMSv2 gRPC service & protobuf API |
| PKCS#11 / HSM | `github.com/eclipse-keypont/crypto11` `v1.6.8` (migrated from `ThalesIgnite/crypto11`) | PKCS#11 AEAD encryption/decryption |
| HashiCorp Vault | `github.com/hashicorp/vault/api` `v1.23.0` (`auth/kubernetes` `v0.12.0`, `auth/cert`) | Transit secrets engine & Vault authentication |
| Logging | `go.uber.org/zap` `v1.28.0` | Structured application logging |

Based on a gRPC architecture requirement from the Kubernetes project, kleidi lives close to the API server on the master node(s).   
kleidi depends on a custom ```initContainer``` to streamline the bootstrap of both SoftHSM and PCKS#11 interface using two volumes:   
* ```/opt/kleidi/``` to store the ```config.json``` 
* ```/var/lib(64)/softhsm/``` to set up the HSM token 

With successful ```initContainer```, the ```kleidi-kms-plugin``` container starts and accesses three volumes:   
* ```/opt/kleidi/``` to access the ```config.json``` 
* ```/var/lib(64)/softhsm/``` to access the token 
* ```/tmp/kleidi``` to create the gRPC socket 

![kleidiv0.1](images/kleidiv0.1.drawio.png)

## Why 1.29 or later?
***Stability!***   

Any prior release marked KMSv2 as non-stable. Here is the extract from the [Kubernetes documentation](https://kubernetes.io/docs/tasks/administer-cluster/kms-provider/#before-you-begin):  
*The version of Kubernetes that you need depends on which KMS API version you have selected. Kubernetes recommends using KMS v2.*   
* *If you selected KMS API v2, you should use Kubernetes v1.29 (if you are running a different version of Kubernetes that also supports the v2 KMS API, switch to the documentation for that version of Kubernetes).*
* *If you selected KMS API v1 to support clusters before version v1.27 or if you have a legacy KMS plugin that only supports KMS v1, any supported Kubernetes version will work. This API is deprecated as of Kubernetes v1.28. Kubernetes does not recommend the use of this API.*