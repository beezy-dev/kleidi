default: help

.PHONY: help vet gosec vulncheck test test-scripts test-k8s test-site build build-dev scan notice notice-check pkg qa qa-tpm2 commit

help: ## show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%-12s %s\n", $$1, $$2}'

vet: ## run go vet
	go vet ./...

gosec: ## run gosec static security scan
	go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 ./...

vulncheck: ## run govulncheck vulnerability scan (pure-Go and CGO)
	CGO_ENABLED=0 go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
	CGO_ENABLED=1 go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

test: ## run unit tests with race detector
	go test -race -v ./...

build: ## production container build
	./prdContainerBuild.sh

build-dev: ## dev container build
	./devContainerBuild.sh

scan: ## vulnerability scan with grype
	grype dir:.

notice: ## generate NOTICE file from compiled Go dependencies
	./scripts/generate-notice.sh

notice-check: ## verify NOTICE file is up to date
	./scripts/generate-notice.sh --check

test-scripts: ## run unit tests for repository scripts
	python3 -B -m unittest discover -s scripts -p 'test_*.py' -v

qa: ## run repeatable end-to-end QA suite
	./scripts/qa/run-e2e-qa.sh

qa-tpm2: ## run standalone TPM 2.0 (swtpm) E2E QA (no containers needed)
	./scripts/qa/run-tpm2-qa.sh

test-k8s: ## lint and verify Helm chart and Kustomize overlays
	./scripts/qa/test-k8s-manifests.sh

test-site: ## validate https://kleidi.beezy.dev static site HTML, CSS, and links
	python3 site/test_site.py

pkg: ## build pure-Go .deb, .rpm, and immutable-OS .tar.gz packages in dist/
	./scripts/build-packages.sh

commit: ## quick commit
	git add --all . && git commit -m "makefile commit"
