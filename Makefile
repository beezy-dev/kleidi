default: help

.PHONY: help vet test build build-dev scan commit

help: ## show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%-12s %s\n", $$1, $$2}'

vet: ## run go vet
	go vet ./...

test: ## run unit tests with race detector
	go test -race -v ./...

build: ## production container build
	./prdContainerBuild.sh

build-dev: ## dev container build
	./devContainerBuild.sh

scan: ## vulnerability scan with grype
	grype dir:.

commit: ## quick commit
	git add --all . && git commit -m "makefile commit"
