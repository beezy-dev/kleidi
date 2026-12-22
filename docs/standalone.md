# Standalone Linux Encryption Mode (`kleidi.crypto.v1`)

In Kleidi `v2.0`, the daemon and CLI extend beyond Kubernetes KMSv2 to provide general-purpose envelope encryption on Linux hosts across **TPM 2.0**, **HashiCorp Vault**, and **SoftHSM / PKCS#11**.

---

## Daemon Server Modes (`-mode`)

The `-mode` flag controls which gRPC services Kleidi registers on the Unix domain socket (`-listen`):

| `-mode` | Services Exposed | Primary Use Case |
| :--- | :--- | :--- |
| `kmsv2` (default) | `v2.KeyManagementService` (`k8s.io/kms/apis/v2`) | Kubernetes API server `EncryptionConfiguration` |
| `standalone` | `kleidi.crypto.v1.CryptoService` ([api/crypto/v1/crypto.proto](../api/crypto/v1/crypto.proto)) | Standalone Linux services and CLI workflows without Kubernetes |
| `both` | Both `kmsv2` and `kleidi.crypto.v1.CryptoService` | Co-located Kubernetes control-plane + host encryption daemon on one socket |

---

## `kleidi.crypto.v1.CryptoService` gRPC API

- `Status(StatusRequest) returns (StatusResponse)`: returns provider protocol `version` (`"v2"`), `healthz` (`"ok"` or `"nok"`), `key_id`, and active `provider` name (`tpm2`, `hvault`, `pkcs11`). Unhealthy backends return `healthz="nok"` with a nil RPC error so callers can inspect status details.
- `Encrypt(EncryptRequest) returns (EncryptResponse)`: seals arbitrary binary `plaintext` using the active key and returns `ciphertext`, `key_id`, and provider `annotations`.
- `Decrypt(DecryptRequest) returns (DecryptResponse)`: validates `ciphertext` and `key_id` and unseals using the corresponding historical or active key.

---

## CLI Subcommands (`status`, `encrypt`, `decrypt`)

Subcommands run in either **daemon mode** (`-socket=...`, low-latency RPC over a running `kleidi` service) or **direct mode** (`-provider=... -configfile=...`, one-shot provider invocation without a running daemon):

### Check Provider Readiness

```bash
# Daemon mode
kleidi-kms-plugin status -socket=/run/kleidi/kleidi-kms-plugin.socket

# Direct mode (e.g. hardware TPM 2.0)
kleidi-kms-plugin status -provider=tpm2 -configfile=/etc/kleidi/config.json
```

### Encrypt and Decrypt Files or Pipelines

Encrypted outputs use a portable `kleidi.crypto.v1` JSON envelope (`0600` file permissions when using `-out`), supporting arbitrary binary inputs up to 16 MiB:

```bash
# Daemon mode (file-to-file)
kleidi-kms-plugin encrypt \
  -socket=/run/kleidi/kleidi-kms-plugin.socket \
  -in=/etc/app/secret.bin \
  -out=/etc/app/secret.enc.json

kleidi-kms-plugin decrypt \
  -socket=/run/kleidi/kleidi-kms-plugin.socket \
  -in=/etc/app/secret.enc.json \
  -out=/etc/app/secret.bin

# Direct mode via stdin/stdout pipeline
printf 'db-password' | kleidi-kms-plugin encrypt -provider=tpm2 -configfile=/etc/kleidi/config.json > secret.enc.json
kleidi-kms-plugin decrypt -provider=tpm2 -configfile=/etc/kleidi/config.json -in=secret.enc.json
```

---

## Enabling Standalone or Dual Mode in `systemd`

In `/etc/kleidi/kleidi.env` (see [docs/systemd.md](systemd.md)):

```dotenv
KLEIDI_PROVIDER=tpm2
KLEIDI_CONFIGFILE=/etc/kleidi/config.json
KLEIDI_LISTEN=unix:///run/kleidi/kleidi-kms-plugin.socket
KLEIDI_SOCKET_MODE=0660
KLEIDI_EXTRA_ARGS=-mode=standalone -metrics-addr=127.0.0.1:9090
```
