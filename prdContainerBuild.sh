#!/bin/bash
#############################################################################
# Script Name  :   containerBuild.sh                                                                                           
# Description  :   Build container images with Git commit as a tag                                                                              
# Args         :   
# Author       :   rom@beezy.dev
# Issues       :   Issues&PR https://github.com/beezy-dev/kleidi.git
#############################################################################

set -euo pipefail

# Define some colours for later
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[1;34m'
NC='\033[0m' # No Color


# Define variables 
VERSION=$(git log -1 --pretty=%h)
GITREPO="https://github.com/beezy-dev/kleidi.git" 
CONTREG="ghcr.io/beezy-dev/kleidi-kms-plugin" 
INITREG="ghcr.io/beezy-dev/kleidi-kms-init" 
BUILDDT=$(date '+%F_%H:%M:%S' )

STR="'$*'" 

# echo 
# echo -e "${NC}Running gosec with report ${BLUE}results.sarif${NC}."
# gosec -no-fail -fmt sarif -out results.sarif ./...

# echo 
# echo -e "${NC}Git commit with message ${BLUE}$STR${NC}."
# git add --all && git commit -m "$STR" 

# echo -e "${NC}Git push to ${BLUE}$GITREPO${NC}." 
# git push

echo -e "${NC}Building kleidi pure-Go (TPM 2.0 + Vault) container image ${BLUE}$CONTREG:pure-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f Containerfile-kleidi-kms-pure -t "$CONTREG:pure-$VERSION" -t "$CONTREG:pure-latest" --build-arg VERSION="$VERSION" .

echo -e "${NC}Building kleidi vault container image ${BLUE}$CONTREG:vault-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f Containerfile-kleidi-kms-vault -t "$CONTREG:vault-$VERSION" -t "$CONTREG:vault-latest" --build-arg VERSION="$VERSION" .

echo -e "${NC}Building kleidi hsm container image ${BLUE}$CONTREG:hsm-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f Containerfile-kleidi-kms-hsm -t "$CONTREG:hsm-$VERSION" -t "$CONTREG:hsm-latest" --build-arg VERSION="$VERSION" .

echo -e "${NC}Pushing containers to ${BLUE}$CONTREG${NC} with tags ${BLUE}$VERSION${NC} and ${BLUE}latest${NC}."
podman push "$CONTREG:pure-$VERSION"
podman push "$CONTREG:pure-latest"
podman push "$CONTREG:vault-$VERSION"
podman push "$CONTREG:vault-latest"
podman push "$CONTREG:hsm-$VERSION"
podman push "$CONTREG:hsm-latest"

echo -e "${NC}Building kleidi hsm init container image ${BLUE}$INITREG:hsm-$VERSION${NC} on ${BLUE}$BUILDDT${NC}."
podman build -f configuration/kleidi-init/Containerfile -t "$INITREG:hsm-$VERSION" -t "$INITREG:hsm-latest" --build-arg VERSION="$VERSION" .
podman push "$INITREG:hsm-$VERSION"
podman push "$INITREG:hsm-latest"