#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist}"
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)}"
VERSION="${VERSION#v}"
# Debian dpkg requires package versions to start with a digit (shallow checkouts without tags return a bare SHA).
if [[ ! "$VERSION" =~ ^[0-9] ]]; then
  VERSION="0.0.0-${VERSION}"
fi
ARCHS="${ARCHS:-amd64 arm64}"
NFPM_VERSION="${NFPM_VERSION:-v2.45.0}"

mkdir -p "$OUT_DIR"

for arch in $ARCHS; do
  bin_dir="$OUT_DIR/bin_${arch}"
  mkdir -p "$bin_dir"
  bin_path="$bin_dir/kleidi-kms-plugin"

  echo "==> Building pure-Go kleidi-kms-plugin (linux/$arch, version=$VERSION)"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
    -ldflags "-s -w -X main.kleidiVersion=${VERSION}" \
    -o "$bin_path" ./cmd/kleidi

  echo "==> Packaging .deb and .rpm for linux/$arch"
  nfpm_cfg="$OUT_DIR/nfpm_${arch}.yaml"
  sed \
    -e "s|\${ARCH}|${arch}|g" \
    -e "s|\${VERSION}|${VERSION}|g" \
    -e "s|\${BINARY_PATH}|${bin_path}|g" \
    "$ROOT_DIR/deploy/packaging/nfpm.yaml" > "$nfpm_cfg"

  go run "github.com/goreleaser/nfpm/v2/cmd/nfpm@${NFPM_VERSION}" package \
    --config "$nfpm_cfg" \
    --packager deb \
    --target "$OUT_DIR/kleidi_${VERSION}_linux_${arch}.deb"

  go run "github.com/goreleaser/nfpm/v2/cmd/nfpm@${NFPM_VERSION}" package \
    --config "$nfpm_cfg" \
    --packager rpm \
    --target "$OUT_DIR/kleidi_${VERSION}_linux_${arch}.rpm"

  rm -f "$nfpm_cfg"

  echo "==> Packaging immutable-OS tarball for linux/$arch"
  stage_dir="$OUT_DIR/stage_${arch}"
  rm -rf "$stage_dir"
  mkdir -p "$stage_dir/deploy/systemd" "$stage_dir/configuration/kleidi"
  cp "$bin_path" "$stage_dir/kleidi-kms-plugin"
  cp "$ROOT_DIR/LICENSE" "$ROOT_DIR/NOTICE" "$stage_dir/"
  cp "$ROOT_DIR/deploy/systemd/kleidi.service" \
     "$ROOT_DIR/deploy/systemd/kleidi-softhsm.conf" \
     "$ROOT_DIR/deploy/systemd/kleidi.sysusers" \
     "$ROOT_DIR/deploy/systemd/kleidi.tmpfiles" \
     "$ROOT_DIR/deploy/systemd/kleidi.env.example" \
     "$ROOT_DIR/deploy/systemd/init-softhsm.sh" \
     "$stage_dir/deploy/systemd/"
  cp "$ROOT_DIR/configuration/kleidi/tpm2-config.json" "$stage_dir/configuration/kleidi/"

  tar -C "$stage_dir" -czf "$OUT_DIR/kleidi_${VERSION}_linux_${arch}.tar.gz" .
  rm -rf "$stage_dir" "$bin_dir"
done

(cd "$OUT_DIR" && sha256sum "kleidi_${VERSION}_"*.* > SHA256SUMS)
echo "==> Packages written to $OUT_DIR:"
ls -lh "$OUT_DIR"
