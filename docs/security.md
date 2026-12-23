# Security

## Reporting Potential Security Issues

If you have encountered a potential security vulnerability in this project,
please **report it to us at git@beezy.dev and not via an GitHub issue**.  

We will work with you to verify the vulnerability, build a patch, validate  
the fix, and finally issue a public report. 

When reporting issues, please provide the following information:
- Component(s) affected
- A description indicating how to reproduce the issue
- A summary of the security vulnerability and impact

We request that you contact us via the email address above and give the
project contributors a chance to resolve the vulnerability and issue a new
release prior to any public exposure; this helps protect the project's
users, and provides them with a chance to upgrade and/or update in order to
protect their applications.

## Policy

If we verify a reported security vulnerability, our policy is:

- We will patch the current release branch, as well as the immediate prior minor
  release branch.

- After patching the release branches, we will immediately issue new security
  fix releases for each patched release branch.

- A security advisory will be released on the project GitHub repository detailing the
  vulnerability, as well as recommendations for end-users to protect themselves.

## Vulnerability Scanning & Dependency Baseline

The repository is built on Go `1.27.5` and verified with [Grype](https://github.com/anchore/grype), [gosec](https://github.com/securego/gosec), and [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck):

- Reachability vulnerability scan: `make vulncheck` (`go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...` for both `CGO_ENABLED=0` pure-Go and `CGO_ENABLED=1` CGO builds; runs on PRs, pushes, and a weekly Monday schedule in CI)
- Source and module scan: `grype dir:.` (`make scan`)
- Compiled binary scan: `grype file:<path-to-kleidi-kms-plugin>` (both `CGO_ENABLED=0` pure-Go and `CGO_ENABLED=1` binaries)
- Container image scan: `grype docker-archive:<image.tar> --only-fixed --fail-on high` (0 Critical/High fixed CVEs; all runtime images execute as non-root `65532:65532`)
- Static security analysis: `make gosec` (`go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 ./...`, 0 issues)
- License policy gate: `make notice-check` (`./scripts/generate-notice.sh --check` via `scripts/notice_gen.py`, enforcing allowed SPDX licenses `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC` with explicit audited exceptions for Vault SDK `MPL-2.0` modules and `BSL-1.1` `github.com/hashicorp/vault/api/auth/cert`, and keeping `NOTICE` / `site/v2/NOTICE.txt` in sync)
- Dependency updates: [`.github/dependabot.yml`](../.github/dependabot.yml) opens weekly grouped PRs against `dev/v2` for Go modules and GitHub Actions (ignoring `github.com/hashicorp/vault/api/auth/cert` until its local replacement)
- Dependency posture & license audit: see [Dependency Posture](dependency-posture.md) (latest full 8-phase E2E QA report: [qa-96df0db.md](qa/qa-96df0db.md))
- Automated CI checks: [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs `govulncheck` (pure-Go & CGO, plus weekly schedule), `go vet`, `gosec`, `notice-check`, script unit tests, `go test -race`, pure-Go & CGO builds, `systemd` `.deb` verification, hardened container builds, SBOM generation, and Grype scans on pushes and pull requests

All direct and transitive Go module dependencies are maintained at patched versions with zero known CVEs reported by Grype and zero reachable vulnerabilities reported by `govulncheck`.
