# Running Kleidi with `systemd` on Linux

Kleidi `v2.0` supports running natively on Linux hosts under `systemd` (no container runtime or `kubelet` required for standalone Linux or control-plane cold-boot deployments).

## Architecture & Packaging

- **Pure-Go binary (`CGO_ENABLED=0`)**: Serves both **TPM 2.0** (`/dev/tpmrm0`, `swtpm`) and **HashiCorp Vault** (`cert` and `k8s` auth) in one statically linked binary with zero runtime `libc` or container dependencies.
- **Native OS packages (`make pkg`)**: Built with `nfpm` / `.goreleaser.yaml` for `linux/amd64` and `linux/arm64`:
  - `.deb` (Debian / Ubuntu)
  - `.rpm` (RHEL / Fedora / Rocky / Alma)
  - `.tar.gz` (Immutable Linux distributions such as Flatcar / Talos / Fedora CoreOS / openSUSE MicroOS)
- **SoftHSM / PKCS#11**: Requires a CGO-enabled binary (`CGO_ENABLED=1`), host `softhsm2` / `opensc` packages, and the optional `systemd` drop-in (`kleidi-softhsm.conf`).

### Installed Files (`.deb` / `.rpm`)

| Path | Purpose |
| :--- | :--- |
| `/usr/bin/kleidi-kms-plugin` | Pure-Go Kleidi KMSv2 binary (`TPM 2.0` + `Vault`) |
| `/usr/lib/systemd/system/kleidi.service` | Hardened `Type=notify` `systemd` unit (`sd_notify` `READY=1`/`STOPPING=1`) |
| `/usr/lib/sysusers.d/kleidi.conf` | Creates system user/group `kleidi` and adds it to supplementary group `tss` |
| `/usr/lib/tmpfiles.d/kleidi.conf` | Creates `/run/kleidi`, `/var/lib/kleidi`, and `/etc/kleidi` |
| `/usr/libexec/kleidi/init-softhsm.sh` | Idempotent `ExecStartPre` SoftHSMv2 token initialization script |
| `/etc/kleidi/kleidi.env` | Environment file (`KLEIDI_PROVIDER`, `KLEIDI_CONFIGFILE`, `KLEIDI_LISTEN`, `KLEIDI_SOCKET_MODE`) |
| `/etc/kleidi/config.json` | Default TPM 2.0 configuration template |

---

## Installation

### Signed APT Repository (Debian / Ubuntu)

```bash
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

### Signed DNF / YUM Repository (RHEL / Rocky / Alma / Fedora)

```bash
cat <<'EOF' | sudo tee /etc/yum.repos.d/kleidi.repo >/dev/null
[kleidi]
name=Kleidi Repository
baseurl=https://kleidi.beezy.dev/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://kleidi.beezy.dev/gpg.asc
EOF
sudo dnf install -y kleidi
```

### Direct Package Install (GitHub Releases)

#### Debian / Ubuntu (`.deb`)

```bash
sudo apt-get install -y ./kleidi_<version>_linux_amd64.deb
```

#### RHEL / Fedora (`.rpm`)

```bash
sudo dnf install -y ./kleidi_<version>_linux_amd64.rpm
```

### Immutable Linux (`.tar.gz`)

```bash
tar -xzf kleidi_<version>_linux_amd64.tar.gz -C /tmp/kleidi-pkg
sudo install -m 0755 /tmp/kleidi-pkg/kleidi-kms-plugin /usr/local/bin/kleidi-kms-plugin
sudo install -m 0644 /tmp/kleidi-pkg/deploy/systemd/kleidi.sysusers /etc/sysusers.d/kleidi.conf
sudo install -m 0644 /tmp/kleidi-pkg/deploy/systemd/kleidi.tmpfiles /etc/tmpfiles.d/kleidi.conf
sudo install -m 0644 /tmp/kleidi-pkg/deploy/systemd/kleidi.service /etc/systemd/system/kleidi.service
sudo sed -i 's|/usr/bin/kleidi-kms-plugin|/usr/local/bin/kleidi-kms-plugin|' /etc/systemd/system/kleidi.service
sudo systemd-sysusers
sudo systemd-tmpfiles --create
sudo systemctl daemon-reload
```

### Package Distribution & Checksum Verification

- **Current `v2.0.0` Distribution:** Native APT (`.deb`) and DNF/YUM (`.rpm`) package repositories are hosted as a GPG-signed static feed at [`https://kleidi.beezy.dev/packages/`](https://kleidi.beezy.dev/packages/) (`/apt`, `/rpm/$basearch`, `/gpg.asc`), generated alongside GitHub Release assets (`SHA256SUMS`, keyless Cosign signatures, and SPDX SBOMs). Container images and the Helm chart are published via `ghcr.io`.
- **Why GitHub Pages instead of GitHub Packages:** GitHub Packages supports OCI/Docker (`ghcr.io`), npm, Maven, Gradle, NuGet, and RubyGems, but does **not** natively host APT or RPM repositories; publishing static GPG-signed metadata via `gh-pages` keeps everything inside GitHub with zero external vendor dependencies (see [kleidiv2.md](../kleidiv2.md) ADR-9).

Verify downloaded release packages against `SHA256SUMS` and Cosign before installing:

```bash
cosign verify-blob \
  --certificate SHA256SUMS.pem \
  --signature SHA256SUMS.sig \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp 'https://github\.com/beezy-dev/kleidi/\.github/workflows/release\.yml@refs/tags/v.*' \
  SHA256SUMS

sha256sum -c --ignore-missing SHA256SUMS
```

---

## Provider Configuration

### 1. TPM 2.0 (Default)

The package defaults to `KLEIDI_PROVIDER=tpm2` with `/etc/kleidi/config.json` pointing to `/dev/tpmrm0` and `/var/lib/kleidi/tpm2/keys`.

1. Verify `kleidi` belongs to `tss` and can access `/dev/tpmrm0`:
   ```bash
   id kleidi
   ls -l /dev/tpmrm0
   ```
2. Bootstrap the SRK and initial versioned KEK (or rely on `"autoInit": true` on first startup):
   ```bash
   sudo -u kleidi kleidi-kms-plugin tpm init -configfile=/etc/kleidi/config.json
   ```
3. Enable and start `kleidi.service`:
   ```bash
   sudo systemctl enable --now kleidi.service
   sudo systemctl status kleidi.service
   ```

See [docs/tpm2.md](tpm2.md) for HA cluster KEK distribution (`export-srk`, `wrap-for-node`, `import-bundle`) and offline DR escrow.

### 2. HashiCorp Vault (mTLS `cert` Auth)

Configure `/etc/kleidi/kleidi.env`:

```dotenv
KLEIDI_PROVIDER=hvault
KLEIDI_CONFIGFILE=/etc/kleidi/config.json
KLEIDI_LISTEN=unix:///run/kleidi/kleidi-kms-plugin.socket
KLEIDI_SOCKET_MODE=0660
KLEIDI_EXTRA_ARGS=-metrics-addr=127.0.0.1:9090
VAULT_CACERT=/etc/kleidi/tls/ca.crt
VAULT_CLIENT_CERT=/etc/kleidi/tls/client.crt
VAULT_CLIENT_KEY=/etc/kleidi/tls/client.key
```

Ensure TLS files and `/etc/kleidi/config.json` are readable by group `kleidi` (`chown root:kleidi`, `chmod 0640`), then restart `kleidi.service`.

### 3. SoftHSM / PKCS#11 (`CGO_ENABLED=1` Build Only)

Pure-Go binaries (`CGO_ENABLED=0`) intentionally return `softhsm/pkcs11 provider requires a CGO-enabled build (CGO_ENABLED=1)` if `-provider=softhsm` is requested. To use SoftHSM with `systemd`:

1. Build and install a CGO-enabled binary:
   ```bash
   CGO_ENABLED=1 go build -trimpath -o /usr/bin/kleidi-kms-plugin ./cmd/kleidi
   ```
2. Install host dependencies (`softhsm2`, `opensc`, `jq`) and copy the drop-in override:
   ```bash
   sudo install -d -m 0755 /etc/systemd/system/kleidi.service.d
   sudo cp /usr/share/doc/kleidi/examples/kleidi-softhsm.conf /etc/systemd/system/kleidi.service.d/softhsm.conf
   ```
3. Set `KLEIDI_PROVIDER=softhsm` in `/etc/kleidi/kleidi.env`, place your SoftHSM JSON config in `/etc/kleidi/config.json`, ensure `/var/lib/softhsm/tokens` is owned by `kleidi:kleidi`, and run:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart kleidi.service
   ```

---

## Kubernetes Socket Integration & Hardening

`kleidi.service` orders `Before=kubelet.service` so the KMSv2 Unix socket (`/run/kleidi/kleidi-kms-plugin.socket`) is ready (`sd_notify` `READY=1`) before `kube-apiserver` starts:

- Point `EncryptionConfiguration`'s `kms.endpoint` at `unix:///run/kleidi/kleidi-kms-plugin.socket`. (Because `kleidi.service` enables `PrivateTmp=yes` and `ProtectSystem=strict`, placing the socket under `/tmp/kleidi` requires an explicit drop-in overriding `PrivateTmp=no` and `ReadWritePaths=/tmp/kleidi` so `kube-apiserver` can see the host path.)
- Unit security directives include `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `DevicePolicy=closed`, `DeviceAllow=/dev/tpmrm0 rw`, and `ReadWritePaths=/var/lib/kleidi /run/kleidi`.

---

See [docs/standalone.md](standalone.md) for setting `-mode=standalone` or `-mode=both` via `KLEIDI_EXTRA_ARGS` and using `kleidi-kms-plugin status|encrypt|decrypt`.

## Troubleshooting

```bash
journalctl -u kleidi.service -f
curl -sf http://127.0.0.1:9090/healthz
curl -sf http://127.0.0.1:9090/metrics | grep kleidi_kms_
```

For repeatable single-VM resilience, backup/restore, socket watchdog, crash recovery, and package upgrade verification against `.deb` and `.rpm` hosts, see [docs/resilience-dr-test-matrix.md](resilience-dr-test-matrix.md).
