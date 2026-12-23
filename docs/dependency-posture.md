# Kleidi Dependency Posture

Scope: the **56 third-party Go modules** compiled into `./cmd/kleidi` (17 direct, 39 indirect) with `CGO_ENABLED=1` on Go `1.27.5` (including the new MIT-licensed `github.com/pandatix/go-abnf v0.5.5` pulled transitively by `github.com/prometheus/common v0.74.0`).

Baseline collected: `2026-12-23`. Post-Phase-1–3 state verified at commit `96df0db` on branch `chore/dependency-posture` (full 8-phase E2E QA report: [qa-96df0db.md](qa/qa-96df0db.md)).

## Summary

| Check | Result |
|---|---|
| Known / reachable vulnerabilities | **None** (`OSV.dev` baseline, `govulncheck@v1.11.0` for `CGO_ENABLED=0` & `CGO_ENABLED=1`, and Grype on repo, binaries & all 4 OCI images) |
| License policy gate | **Active** — enforced by `make notice-check` ([generate-notice.sh](../scripts/generate-notice.sh) / [notice_gen.py](../scripts/notice_gen.py)); `NOTICE` and `site/v2/NOTICE.txt` synced |
| Allowed SPDX licenses | `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC` |
| Non-open-source license (excepted) | **1**: `github.com/hashicorp/vault/api/auth/cert` (`BSL-1.1`, explicitly labeled in [NOTICE](../NOTICE), scheduled for Phase 4 replacement) |
| Copyleft (MPL-2.0, excepted) | **11 modules**, all via `github.com/hashicorp/vault/api` (tracked for Phase 6 decision) |
| Archived upstream repos | **2**: `mitchellh/mapstructure` (real concern via `vault/api`), `go.opentelemetry.io/auto/sdk` (watch only, see below) |
| Provenance | `github.com/eclipse-keypont/crypto11` confirmed correct by the maintainer |
| Automated update & scan cadence | Dependabot weekly grouped updates ([dependabot.yml](../.github/dependabot.yml)) + weekly Monday `06:00 UTC` security scan in [ci.yml](../.github/workflows/ci.yml) |

## Items Requiring Future Action

### 1. `github.com/hashicorp/vault/api/auth/cert` (`BSL-1.1`, temporary exception)
- Licensor is IBM (`Business Source License 1.1`, Licensed Work "Vault 1.15.0 or later"). The other two Vault modules, `api` and `auth/kubernetes`, are `MPL-2.0`.
- Previously masked as `[See upstream LICENSE]`; now explicitly labeled `[BSL-1.1]` in [NOTICE](../NOTICE) and [site/v2/NOTICE.txt](../site/v2/NOTICE.txt) and tracked in `LICENSE_EXCEPTIONS` in [notice_gen.py](../scripts/notice_gen.py).
- Ignored in [dependabot.yml](../.github/dependabot.yml) until replaced in Phase 4.
- The module is **152 lines**: a POST to `auth/<mount>/login` with the role name and a TLS client cert. It will be replaced locally from the public Vault/OpenBao HTTP API docs in Phase 4.

### 2. Archived upstream repos
| Module | Status | Reached through | Action |
|---|---|---|---|
| `mitchellh/mapstructure` (pinned to a Dec 2023 commit) | Archived (last push 2024-06) | `vault/api`, `parseutil` | Goes away with a `vault/api` rewrite (Phase 6 Option C) |
| `go.opentelemetry.io/auto/sdk` `v1.2.2` | Repo `opentelemetry-go-instrumentation` archived 2026-11-20, deprecated in favor of OpenTelemetry eBPF Instrumentation (OBI). [Migration guide](https://github.com/open-telemetry/opentelemetry-go-instrumentation/blob/main/MIGRATION.md) | `internal/observability` → `go.opentelemetry.io/otel` → `go.opentelemetry.io/otel/internal/global` → `go.opentelemetry.io/auto/sdk` | **Watch only** |

The OBI migration covers users of the eBPF auto-instrumentation agent. Kleidi uses the manual OTel SDK, which is not deprecated. `auto/sdk` is a transitive shim inside OTel core that does nothing without an agent. On each `otel` bump, check `go mod why -m go.opentelemetry.io/auto/sdk`.

### 3. `MPL-2.0` modules (11, temporary exceptions)
All 11 modules come in solely through the Vault provider (`github.com/hashicorp/vault/api`):
`vault/api`, `vault/api/auth/kubernetes`, `errwrap`, `go-cleanhttp`, `go-multierror`, `go-retryablehttp`, `go-rootcerts`, `go-secure-stdlib/parseutil`, `go-secure-stdlib/strutil`, `go-sockaddr`, and `hcl`.

## Verify or Watch

- **`github.com/eclipse-keypont/crypto11` `v1.6.8`** (MIT, active). Provenance confirmed by the maintainer. Used only for the PKCS#11 provider (`CGO_ENABLED=1`), bringing in:
  - `github.com/thales-e-security/pool` `v0.0.2` (Apache-2.0, last push 2020)
  - `github.com/pkg/errors` `v0.9.1` (BSD-2-Clause, feature-complete)
  - `github.com/miekg/pkcs11` `v1.1.2` (BSD-3-Clause, active)
- **HashiCorp helpers with older tags:** `errwrap` (2020), `go-multierror` (2021), `go-cleanhttp` (2021), `strutil` (2021), `go-sockaddr` (2024).
- **Duplicate backoff libraries:** `cenkalti/backoff/v4` arrives via `vault/api`; `cenkalti/backoff/v7` arrives via OTLP.
- **Stable low-risk older releases:** `beorn7/perks` (2019), `munnerz/goautoneg` (2019), `ryanuber/go-glob` (2019), `go-logr/stdr` (2021), `google/uuid` (2024), `cespare/xxhash/v2` (2024).

## Phase 1 Module Updates (Completed)

| Module | Previous | Current | Status |
|---|---|---|---|
| `k8s.io/kms` (direct) | `v0.37.4` | `v0.38.0` | **Completed** (`5e3a6bb`) |
| `github.com/prometheus/common` | `v0.72.0` | `v0.74.0` | **Completed** (`6b2b29d`, adds MIT `github.com/pandatix/go-abnf v0.5.5`) |
| `github.com/prometheus/procfs` | `v0.22.0` | `v0.23.0` | **Completed** (`6b2b29d`) |
| `github.com/grpc-ecosystem/grpc-gateway/v2` | `v2.34.0` | `v2.35.0` | **Completed** (`6b2b29d`) |
| `go.opentelemetry.io/proto/otlp` | `v1.11.0` | `v1.12.0` | **Completed** (`6b2b29d`) |
| `github.com/cenkalti/backoff/v7` | `v7.0.3` | `v7.1.0` | **Completed** (`6b2b29d`) |
| `google.golang.org/genproto/googleapis/{api,rpc}` | `2026-12-02` pseudo | `2026-12-21` pseudo | **Completed** (`6b2b29d`) |
| `github.com/hashicorp/go-rootcerts` | `v1.0.2` | `v1.1.0` | **Completed** (`bf65560`) |
| `go.uber.org/multierr` | `v1.10.0` | `v1.11.0` | **Completed** (`bf65560`) |
| `github.com/hashicorp/vault/api/auth/cert` | `2026-12-04` pseudo | `2026-12-04` pseudo | **Held intentionally** (BSL-1.1, slated for Phase 4 replacement) |

## Direct Dependencies (17)

| Module | Version | License | Used by | Health |
|---|---|---|---|---|
| `k8s.io/kms` | `v0.38.0` | Apache-2.0 | core, providers, servers | ok |
| `google.golang.org/grpc` | `v1.86.0` | Apache-2.0 | api, server, observability | ok |
| `google.golang.org/protobuf` | `v1.36.12` | BSD-3-Clause | api | ok |
| `go.uber.org/zap` | `v1.28.0` | MIT | logging | ok |
| `github.com/prometheus/client_golang` | `v1.25.0` | Apache-2.0 | observability | ok |
| `go.opentelemetry.io/otel` (+ 6 sub-modules) | `v1.48.0` | Apache-2.0 | observability | ok |
| `otelgrpc` | `v0.73.0` | Apache-2.0 | observability | ok |
| `github.com/google/go-tpm` | `v0.9.8` | Apache-2.0 | tpm2 provider | ok |
| `github.com/eclipse-keypont/crypto11` | `v1.6.8` | MIT | PKCS#11 (`CGO_ENABLED=1`) | ok, provenance confirmed |
| `github.com/hashicorp/vault/api` | `v1.23.0` | MPL-2.0 (exception) | Vault provider | copyleft, brings archived `mapstructure` |
| `github.com/hashicorp/vault/api/auth/kubernetes` | `v0.12.0` | MPL-2.0 (exception) | Vault provider | copyleft |
| `github.com/hashicorp/vault/api/auth/cert` | `2026-12-04` pseudo | **BSL-1.1 (exception)** | Vault provider | non-OSS, scheduled for Phase 4 |

## Does OpenBao Avoid These Dependencies?

No. OpenBao (`github.com/openbao/openbao/api/v2`, inspected at `v2.7.1`) is a fork of Vault 1.14 and keeps `MPL-2.0` plus a nearly identical client dependency tree:

| Question | Answer |
|---|---|
| License of repo and `api` module | **`MPL-2.0`** |
| Rewritten under Apache or MIT? | **No** |
| MPL libraries still required | Yes: `go-cleanhttp`, `go-multierror`, `go-retryablehttp`, `go-secure-stdlib/{parseutil,strutil}`, `go-sockaddr`, `errwrap`, `hcl`, plus `go-hclog` |
| `mapstructure` | Uses maintained `go-viper/mapstructure/v2` directly (archived `mitchellh/mapstructure v1.5.0` remains indirect) |
| `backoff` | `cenkalti/backoff/v5` |
| `ryanuber/go-glob` | Still present (indirect) |
| `auth/cert` module | **Does not exist** (`api/auth/` only has `approle`, `jwt`, `kubernetes`, `ldap`, `userpass`) |
| `auth/kubernetes` | Exists, `MPL-2.0` |

OpenBao's lack of a `cert` auth helper makes a small standalone Apache-2.0 cert-auth library useful to both Vault and OpenBao users.

---

## Plan & Status

| Phase | Scope | Status | Evidence / Effort |
|---|---|---|---|
| **Phase 1** | Grouped module updates (`k8s.io/kms`, observability/gRPC, `go-rootcerts`/`multierr`) | **Completed** | Commits `5e3a6bb`, `6b2b29d`, `bf65560` |
| **Phase 2** | `make vulncheck` (`govulncheck@v1.11.0`, pure-Go & CGO) + scheduled weekly CI job | **Completed** | Commit `b04360c` (0 reachable vulnerabilities) |
| **Phase 3** | License policy gate (`notice_gen.py`, 23 unit tests, `CGO_ENABLED=1` forced, `site/v2/NOTICE.txt` sync), Dependabot config, `results.sarif` cleanup, docs & QA hardening | **Completed** | Commits `124edf9`, `2bc1329`, `96df0db`; E2E QA [qa-96df0db.md](qa/qa-96df0db.md) |
| **Phase 4** | Replace `github.com/hashicorp/vault/api/auth/cert` with local Apache-2.0 implementation (from public HTTP API docs, not copying BSL source) | **Pending** | ~1–2 days |
| **Phase 5** | *(Optional)* Extract cert-auth helper as standalone community library (minimal `Write(ctx, path, data)` interface, Apache-2.0) | **Pending** | ~1–2 days |
| **Phase 6** | Decide on remaining `MPL-2.0` Vault SDK modules: (A) keep `vault/api`, (B) switch to OpenBao `api/v2`, or (C) write minimal local Vault client (~1–1.5 weeks, removes `MPL-2.0`, `mapstructure`, `go-glob`, `go-jose`, `backoff/v4`) | **Pending** | 0–1.5 weeks |

### Operational Notes
- **Dependabot & `NOTICE`:** Because Dependabot updates `go.mod`/`go.sum` without regenerating `NOTICE` and `site/v2/NOTICE.txt`, Go module Dependabot PRs will fail `make notice-check` in CI until `make notice` is run on the PR branch.
- **Weekly CI cron:** In [ci.yml](../.github/workflows/ci.yml), `schedule:` (`cron: '0 6 * * 1'`) runs only the security jobs (`govulncheck`, `test-and-scan`, `containers-and-scan`); non-security jobs are gated off with `if: github.event_name != 'schedule'`. GitHub activates `schedule:` triggers once merged to the default branch (`main`).
