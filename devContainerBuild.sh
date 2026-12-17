#!/bin/bash
#############################################################################
# Script Name  :   devContainerBuild.sh
# Description  :   Build container images for dev testing with Git commit as a tag
# Args         :   Commit message
# Author       :   rom@beezy.dev
# Issues       :   https://github.com/beezy-dev/kleidi.git
#############################################################################

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[1;34m'
NC='\033[0m'

VERSION=$(git log -1 --pretty=%h)
GITREPO="https://github.com/beezy-dev/kleidi.git"
CONTREG="ghcr.io/beezy-dev/kleidi-kms-plugin"
INITREG="ghcr.io/beezy-dev/kleidi-kms-init"
BUILDDT=$(date '+%F_%H:%M:%S')

STR="'$*'"

echo
echo -e "${NC}Running gosec with report ${BLUE}results.sarif${NC}."
go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 -no-fail -fmt sarif -out results.sarif ./...

echo
echo -e "${NC}Git commit (DCO signed-off) with message ${BLUE}$STR${NC}."
git add --all && git commit -s -m "$STR"

echo
echo -e "${NC}Git push to ${BLUE}$GITREPO${NC}."
git push

echo
echo -e "${NC}Building kleidi pure-Go (TPM 2.0 + Vault) dev image ${BLUE}$CONTREG:pure-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f Containerfile-kleidi-kms-pure -t "$CONTREG:pure-$VERSION" -t "$CONTREG:pure-dev" --build-arg VERSION="$VERSION" .

echo
echo -e "${NC}Building kleidi vault dev image ${BLUE}$CONTREG:vault-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f Containerfile-kleidi-kms-vault -t "$CONTREG:vault-$VERSION" -t "$CONTREG:vault-dev" --build-arg VERSION="$VERSION" .

echo
echo -e "${NC}Building kleidi hsm dev image ${BLUE}$CONTREG:hsm-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f Containerfile-kleidi-kms-hsm -t "$CONTREG:hsm-$VERSION" -t "$CONTREG:hsm-dev" --build-arg VERSION="$VERSION" .

echo
echo -e "${NC}Pushing containers to ${BLUE}$CONTREG${NC} with tags ${BLUE}$VERSION${NC} and ${BLUE}dev${NC}."
podman push "$CONTREG:pure-$VERSION"
podman push "$CONTREG:vault-$VERSION"
podman push "$CONTREG:hsm-$VERSION"
podman push "$CONTREG:pure-dev"
podman push "$CONTREG:vault-dev"
podman push "$CONTREG:hsm-dev"

echo
echo -e "${NC}Building kleidi hsm dev init image ${BLUE}$INITREG:hsm-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f configuration/kleidi-init/Containerfile -t "$INITREG:hsm-$VERSION" -t "$INITREG:hsm-dev" --build-arg VERSION="$VERSION" .
podman push "$INITREG:hsm-$VERSION"
podman push "$INITREG:hsm-dev"
